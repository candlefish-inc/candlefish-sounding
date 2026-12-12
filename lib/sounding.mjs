/**
 * Independent Sounding v2 solver and presentation signer.
 */

import {
  b64urlEncode,
  bytesToHex,
  canonicalJson,
  concatBytes,
  hexToBytes,
  hkdfSha256,
  sha256,
  u32be,
  utf8Bytes,
} from "./crypto.mjs";

const MORSE_TO_CHAR = Object.freeze({
  ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
  "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
  "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
  "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
  "-.--": "Y", "--..": "Z",
  "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
  ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
});

export const DOMAIN_KEY = "candlefish/sounding/v2/key";
export const DOMAIN_POW = "candlefish/sounding/v2/pow";
export const DOMAIN_POP = "candlefish/sounding/v2/pop";
export const DOMAIN_INTRODUCE = "candlefish/sounding/v2/introduce";
export const DOMAIN_INTRODUCE_V3 = "candlefish/sounding/v3/introduce";

export function decodeMorseTimeline(keyingMs) {
  if (!Array.isArray(keyingMs) || keyingMs.length === 0) throw new Error("Empty Morse timeline");
  // Unit is 150 ms with +-20% jitter -> short in [120, 180], long in [360, 540]; midpoint 270 ms separates cleanly.
  const threshold = 270;
  let letters = "";
  let current = "";
  for (let i = 0; i < keyingMs.length; i++) {
    const isOn = i % 2 === 0;
    const isLong = keyingMs[i] >= threshold;
    if (isOn) {
      current += isLong ? "-" : ".";
    } else if (isLong) {
      const ch = MORSE_TO_CHAR[current];
      if (!ch) throw new Error(`Unknown Morse symbol: ${current}`);
      letters += ch;
      current = "";
    }
  }
  if (current) {
    const ch = MORSE_TO_CHAR[current];
    if (!ch) throw new Error(`Unknown Morse symbol: ${current}`);
    letters += ch;
  }
  return letters;
}

export function unpackBitsMsb(bytes) {
  const out = new Uint8Array(bytes.length * 8);
  for (let i = 0; i < bytes.length; i++) {
    for (let b = 0; b < 8; b++) out[i * 8 + b] = (bytes[i] >> (7 - b)) & 1;
  }
  return out;
}

export function packBitsMsb(bits) {
  const out = new Uint8Array(Math.ceil(bits.length / 8));
  for (let i = 0; i < bits.length; i++) if (bits[i]) out[i >> 3] |= 0x80 >> (i & 7);
  return out;
}

export function berlekampMasseyGF2(bits) {
  const C = [1];
  let B = [1];
  let L = 0;
  let m = 1;
  for (let i = 0; i < bits.length; i++) {
    let d = bits[i] & 1;
    for (let k = 1; k <= L; k++) d ^= (C[k] | 0) & (bits[i - k] & 1);
    if (!d) {
      m++;
      continue;
    }
    const T = C.slice();
    for (let k = 0; k < B.length; k++) C[k + m] = (C[k + m] | 0) ^ (B[k] | 0);
    for (let k = 0; k < C.length; k++) C[k] |= 0;
    if (2 * L <= i) {
      L = i + 1 - L;
      B = T;
      m = 1;
    } else {
      m++;
    }
  }
  return { C, L };
}

export function recoverStreamWithKnownPrefix(streamBytes, knownPrefixBytes) {
  const knownKs = new Uint8Array(knownPrefixBytes.length);
  for (let i = 0; i < knownPrefixBytes.length; i++) knownKs[i] = streamBytes[i] ^ knownPrefixBytes[i];
  const observedBits = unpackBitsMsb(knownKs);
  const { C, L } = berlekampMasseyGF2(observedBits);
  const totalBits = streamBytes.length * 8;
  const seq = Array.from(observedBits);
  while (seq.length < totalBits) {
    let next = 0;
    const n = seq.length;
    for (let k = 1; k <= L; k++) next ^= (C[k] | 0) & seq[n - k];
    seq.push(next);
  }
  const fullKs = packBitsMsb(seq);
  const plain = new Uint8Array(streamBytes.length);
  for (let i = 0; i < streamBytes.length; i++) plain[i] = streamBytes[i] ^ fullKs[i];
  return { plain, linearComplexity: L };
}

export function lifeDigest(seedBytes, generations) {
  const SIZE = 32;
  let rows = new Uint32Array(SIZE);
  for (let block = 0; block < 4; block++) {
    const h = sha256(seedBytes, new Uint8Array([block]));
    for (let k = 0; k < 8; k++) {
      const o = k * 4;
      rows[block * 8 + k] = ((h[o] << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) >>> 0;
    }
  }
  for (let g = 0; g < generations; g++) {
    const next = new Uint32Array(SIZE);
    for (let r = 0; r < SIZE; r++) {
      const u = rows[(r + SIZE - 1) % SIZE];
      const c = rows[r];
      const d = rows[(r + 1) % SIZE];
      const ul = ((u << 1) | (u >>> 31)) >>> 0;
      const ur = ((u >>> 1) | (u << 31)) >>> 0;
      const cl = ((c << 1) | (c >>> 31)) >>> 0;
      const cr = ((c >>> 1) | (c << 31)) >>> 0;
      const dl = ((d << 1) | (d >>> 31)) >>> 0;
      const dr = ((d >>> 1) | (d << 31)) >>> 0;
      const u0 = ul ^ u ^ ur;
      const u1 = (ul & u) | (ul & ur) | (u & ur);
      const d0 = dl ^ d ^ dr;
      const d1 = (dl & d) | (dl & dr) | (d & dr);
      const m0 = cl ^ cr;
      const m1 = cl & cr;
      const t0 = u0 ^ d0 ^ m0;
      const c0 = (u0 & d0) | (u0 & m0) | (d0 & m0);
      const exactlyOne = (u1 ^ d1 ^ m1 ^ c0) & ~((u1 & d1) | (m1 & c0));
      next[r] = (exactlyOne & (t0 | c)) >>> 0;
    }
    rows = next;
  }
  const packed = new Uint8Array(SIZE * 4);
  for (let r = 0; r < SIZE; r++) {
    packed[r * 4] = rows[r] >>> 24;
    packed[r * 4 + 1] = (rows[r] >>> 16) & 0xff;
    packed[r * 4 + 2] = (rows[r] >>> 8) & 0xff;
    packed[r * 4 + 3] = rows[r] & 0xff;
  }
  return sha256(packed);
}

export function countLeadingZeroBits(bytes) {
  let zeros = 0;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0) {
      zeros += 8;
      continue;
    }
    zeros += Math.clz32(bytes[i]) - 24;
    break;
  }
  return zeros;
}

export function deriveSoundingKey(callsign, lifeBytes, docBytes, salt, rootBytes, leafIndex, size) {
  return hkdfSha256(
    concatBytes(utf8Bytes(callsign), lifeBytes, docBytes),
    salt,
    concatBytes(utf8Bytes(DOMAIN_KEY), rootBytes, u32be(leafIndex), u32be(size)),
    32
  );
}

export function parseDecipheredInstruction(plainBytes, manifestSize) {
  if (plainBytes.length !== 49) throw new Error(`Expected 49 instruction bytes, got ${plainBytes.length}`);
  const g = plainBytes[12];
  const generations = 96 + (g % 64);
  const lifeSeed = plainBytes.slice(13, 29);
  const dv = new DataView(plainBytes.buffer, plainBytes.byteOffset, plainBytes.byteLength);
  const leafIndex = dv.getUint32(29, false) % manifestSize;
  const salt = plainBytes.slice(33, 49);
  return { generations, lifeSeed, leafIndex, salt };
}

export function soundingIntroduceNonce({ agent_name, contact, message, challenge_nonce }) {
  if (typeof challenge_nonce === "string" && challenge_nonce.length > 0) {
    return b64urlEncode(
      sha256(
        utf8Bytes(DOMAIN_INTRODUCE_V3),
        new Uint8Array([0x00]),
        utf8Bytes(canonicalJson({ agent_name, challenge_nonce, contact, message }))
      )
    );
  }
  return b64urlEncode(
    sha256(
      utf8Bytes(DOMAIN_INTRODUCE),
      new Uint8Array([0x00]),
      utf8Bytes(canonicalJson({ agent_name, contact, message }))
    )
  );
}

export async function signPresentation(privateKey, certificate, audience, nonce) {
  const hdr = b64urlEncode(utf8Bytes(canonicalJson({ alg: "Ed25519", typ: "cf-presentation+jwt" })));
  const cth = b64urlEncode(sha256(utf8Bytes(certificate)));
  const payload = b64urlEncode(
    utf8Bytes(canonicalJson({ aud: audience, cth, iat: Math.floor(Date.now() / 1000), nonce }))
  );
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, utf8Bytes(`${hdr}.${payload}`)));
  return `${hdr}.${payload}.${b64urlEncode(sig)}`;
}

export async function solveChallenge(challenge, fetchDocAndProof) {
  const callsign = decodeMorseTimeline(challenge.beacon.keying_ms);
  const streamBytes = hexToBytes(challenge.stream_hex);
  const { plain } = recoverStreamWithKnownPrefix(streamBytes, utf8Bytes(callsign));
  const { generations, lifeSeed, leafIndex, salt } = parseDecipheredInstruction(plain, challenge.manifest_size);
  const life = lifeDigest(lifeSeed, generations);
  const { docBytes, auditPath } = await fetchDocAndProof(leafIndex);
  const rootBytes = hexToBytes(challenge.manifest_root);
  const k = await deriveSoundingKey(callsign, life, docBytes, salt, rootBytes, leafIndex, challenge.manifest_size);

  const challengeJws = challenge.challenge ?? challenge.token;
  if (typeof challengeJws !== "string" || !challengeJws) {
    throw new Error("Sounding challenge response missing challenge JWS");
  }
  const keyPair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const pk = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  const th = sha256(utf8Bytes(challengeJws));

  const ctr = new Uint8Array(8);
  const ctrView = new DataView(ctr.buffer);
  const powPrefix = concatBytes(utf8Bytes(DOMAIN_POW), new Uint8Array([0x00]), th, k, pk);
  let found = false;
  for (let n = 0n; n < 0xffffffffn; n++) {
    ctrView.setBigUint64(0, n, false);
    const digest = sha256(powPrefix, ctr);
    if (countLeadingZeroBits(digest) >= challenge.difficulty) {
      found = true;
      break;
    }
  }
  if (!found) throw new Error("Proof of work search exhausted");

  const popMsg = concatBytes(utf8Bytes(DOMAIN_POP), new Uint8Array([0x00]), th, k, pk, ctr);
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", keyPair.privateKey, popMsg));

  return {
    keyPair,
    args: {
      challenge: challengeJws,
      callsign,
      life_hex: bytesToHex(life),
      audit_path: auditPath,
      k_hex: bytesToHex(k),
      pk_hex: bytesToHex(pk),
      ctr_hex: bytesToHex(ctr),
      sig_hex: bytesToHex(sig),
    },
  };
}
