import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign as nodeSign } from "node:crypto";
import { createServer } from "node:http";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { gzipSync } from "node:zlib";
import {
  b64Encode,
  b64urlEncode,
  bytesToHex,
  canonicalJson,
  dssePae,
  ed25519JwkThumbprintFromRaw,
  ed25519RawToSpkiPem,
  hexToBytes,
  importEd25519PublicJwk,
  isNativeMlDsa65Supported,
  LOG_ANCHOR_PAYLOAD_TYPE,
  makePqProtectedHeaderB64u,
  makeProtectedHeaderB64u,
  MANIFEST_ANCHOR_PAYLOAD_TYPE,
  merkleAuditPath,
  merkleLeafHash,
  merkleNodeHash,
  merkleTreeHead,
  pqJwkThumbprintFromRaw,
  pqPublicBytesFromJwk,
  pqRawToSpkiPem,
  sha256,
  sha256Hex,
  slhJwkThumbprintFromRaw,
  SIG_POLICY_V3,
  utf8Bytes,
  verifyDssePq,
  verifyHybridJws,
  verifyMerkleConsistency,
  verifyMerkleInclusion,
  verifyPqCompactJws,
  verifyRekorEntry,
} from "../lib/crypto.mjs";
import {
  decodeMorseTimeline,
  deriveSoundingKey,
  lifeDigest,
  recoverStreamWithKnownPrefix,
  signPresentation,
  solveChallenge,
  soundingIntroduceNonce,
} from "../lib/sounding.mjs";
import {
  checkPinnedSiteKeys,
  digestFieldsAgree,
  KNOWN_SITE_KEYS,
  NO_RELEASE_DOCUMENT_NOTE,
  parseDnsPin,
  parseDnsPins,
  parseDohTxtData,
  RELEASE_DOCUMENT_SINCE,
  RELEASE_MISMATCH_ERROR,
  releaseMissingError,
  LOG_HEAD_NOT_AT_REKOR_NOTE,
  NO_REKOR_ENTRY_ERROR,
  resolveDnssecPins,
  resolveSiteKeyset,
  sha256OfDigestField,
  UNKNOWN_KEYS_ERROR,
  unknownSiteKeysNote,
  verifySite,
} from "../lib/verify.mjs";

import { nativeSlhTestKeys } from "./fixtures/native-slh.mjs";

const execFileAsync = promisify(execFile);

test("published SKILL.md check vectors: Morse, Life, and HKDF binding", async () => {
  assert.equal(decodeMorseTimeline([451, 150, 150, 150, 451, 150, 150, 451, 150, 150, 150, 150, 451, 150, 150]), "CF");
  // With +-20% jitter:
  assert.equal(decodeMorseTimeline([370, 175, 125, 170, 530, 125, 175, 370, 125, 175, 125, 170, 520, 130, 170]), "CF");

  const life = lifeDigest(hexToBytes("000102030405060708090a0b0c0d0e0f"), 96);
  assert.equal(bytesToHex(life), "052af3a0ab75f4a44456b9d45545f362bfb102ddeb1f09b446701e72216c910c");

  const key = await deriveSoundingKey(
    "CANDLEFISH01",
    life,
    utf8Bytes("example"),
    new Uint8Array(16),
    new Uint8Array(32),
    0,
    1
  );
  assert.equal(bytesToHex(key), "82aeedeca0ff32eecbbdc620df6b7053d3c47c7ab1f2bf48040b909c1a6ffa09");
});

test("Berlekamp-Massey stream recovery from known callsign prefix", () => {
  // Galois LFSR state 0x123456789a, mask 0x800000002d
  let S = 0x123456789an;
  const M = 0x800000002dn;
  const plain = utf8Bytes("CANDLEFISH01" + "0123456789abcdef0123456789abcdef01234");
  const bits = [];
  for (let i = 0; i < plain.length * 8; i++) {
    const b = Number(S & 1n);
    bits.push(b);
    S >>= 1n;
    if (b) S ^= M;
  }
  const cipher = new Uint8Array(plain.length);
  for (let i = 0; i < plain.length; i++) {
    let kb = 0;
    for (let b = 0; b < 8; b++) kb = (kb << 1) | bits[i * 8 + b];
    cipher[i] = plain[i] ^ kb;
  }
  const { plain: recovered, linearComplexity } = recoverStreamWithKnownPrefix(cipher, utf8Bytes("CANDLEFISH01"));
  assert.equal(linearComplexity, 40);
  assert.deepEqual(recovered, plain);
});

test("RFC 6962/9162 Merkle inclusion and BigInt consistency proofs", () => {
  const leaves = Array.from({ length: 14 }, (_, i) => merkleLeafHash(utf8Bytes(`leaf-${i}`)));
  const root = merkleTreeHead(leaves);
  for (let i = 0; i < leaves.length; i++) {
    const path = merkleAuditPath(i, leaves);
    assert.equal(verifyMerkleInclusion(leaves[i], i, leaves.length, path, root), true);
    if (path.length > 0) {
      const bad = path.map((x) => x.slice());
      bad[0][0] ^= 1;
      assert.equal(verifyMerkleInclusion(leaves[i], i, leaves.length, bad, root), false);
    }
  }
  // BigInt safety beyond 2^32 (Rekor scale).
  const left = merkleLeafHash(utf8Bytes("left-2^32"));
  const right = merkleLeafHash(utf8Bytes("right-2^32"));
  const bigRoot = merkleNodeHash(left, right);
  assert.equal(verifyMerkleConsistency(2 ** 32, 2 ** 32 + 1, [right], left, bigRoot), true);
  assert.equal(verifyMerkleConsistency(3 * 2 ** 32, 3 * 2 ** 32 + 1, [right], left, bigRoot), false);
});

test("DNS TXT pin parser, JWK thumbprint, and introduce nonce determinism", () => {
  const pin = parseDnsPin([["v=cf1; manifest=" + "A".repeat(43) + "; online=" + "B".repeat(42) + "A"]]);
  assert.deepEqual(pin, {
    manifest: "A".repeat(43),
    online: "B".repeat(42) + "A",
    raw: "v=cf1; manifest=" + "A".repeat(43) + "; online=" + "B".repeat(42) + "A",
  });
  assert.equal(parseDnsPin([["v=spf1 include:_spf.google.com ~all"]]), null);
  assert.equal(ed25519JwkThumbprintFromRaw(new Uint8Array(32)).length, 43);

  const n1 = soundingIntroduceNonce({ agent_name: "A", contact: "B", message: "C" });
  const n2 = soundingIntroduceNonce({ message: "C", contact: "B", agent_name: "A" });
  const n3 = soundingIntroduceNonce({ agent_name: "A", contact: "B", message: "D" });
  assert.equal(n1, n2);
  assert.notEqual(n1, n3);
});

/** A log like Rekor's with a key of its own: its public key, and the entry it would have for an envelope. */
function standInRekor() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const digest = createHash("sha256").update(publicKey.export({ type: "spki", format: "der" })).digest();
  const logID = digest.toString("hex");
  const entryFor = (envelopeSha256, payloadSha256, verifierPemB64) => {
    const bodyBytes = utf8Bytes(
      JSON.stringify({
        apiVersion: "0.0.1",
        kind: "dsse",
        spec: {
          envelopeHash: { algorithm: "sha256", value: envelopeSha256 },
          payloadHash: { algorithm: "sha256", value: payloadSha256 },
          signatures: [{ signature: "AA==", verifier: verifierPemB64 }],
        },
      })
    );
    const body = b64Encode(bodyBytes);
    const sibling = merkleLeafHash(utf8Bytes("neighbor"));
    const root = merkleNodeHash(sibling, merkleLeafHash(bodyBytes));
    const noteBody = `rekor.sigstore.dev - 999999\n2\n${b64Encode(root)}`;
    const noteSig = nodeSign("sha256", utf8Bytes(`${noteBody}\n`), privateKey);
    const own = { body, integratedTime: 1796360000, logID, logIndex: 1 };
    return {
      ...own,
      verification: {
        signedEntryTimestamp: nodeSign("sha256", utf8Bytes(canonicalJson(own)), privateKey).toString("base64"),
        inclusionProof: {
          checkpoint: `${noteBody}\n\n— rekor.sigstore.dev ${Buffer.concat([digest.subarray(0, 4), noteSig]).toString("base64")}\n`,
          hashes: [bytesToHex(sibling)],
          logIndex: 1,
          rootHash: bytesToHex(root),
          treeSize: 2,
        },
      },
    };
  };
  return { pem: publicKey.export({ type: "spki", format: "pem" }).toString(), entryFor };
}

test("Rekor entry cryptographic verification accepts valid proof and rejects tampered proof", () => {
  const rekor = standInRekor();
  const pubPem = rekor.pem;
  const envSha = "11".repeat(32);
  const paySha = "22".repeat(32);
  const verifierPemB64 = Buffer.from("-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n").toString("base64");
  const entry = rekor.entryFor(envSha, paySha, verifierPemB64);

  const ok = verifyRekorEntry(entry, {
    expectedEnvelopeSha256: envSha,
    expectedPayloadSha256: paySha,
    expectedVerifierPemB64: verifierPemB64,
    rekorPublicKeyPem: pubPem,
  });
  assert.equal(ok.logIndex, 1);

  assert.throws(
    () =>
      verifyRekorEntry(
        { ...entry, verification: { ...entry.verification, inclusionProof: { ...entry.verification.inclusionProof, hashes: ["00".repeat(32)] } } },
        { expectedEnvelopeSha256: envSha, expectedPayloadSha256: paySha, expectedVerifierPemB64: verifierPemB64, rekorPublicKeyPem: pubPem }
      ),
    /Merkle inclusion proof/
  );
  assert.throws(
    () =>
      verifyRekorEntry(
        { ...entry, verification: { ...entry.verification, inclusionProof: { ...entry.verification.inclusionProof, logIndex: 5 } } },
        { expectedEnvelopeSha256: envSha, expectedPayloadSha256: paySha, expectedVerifierPemB64: verifierPemB64, rekorPublicKeyPem: pubPem }
      ),
    /missing valid inclusionProof/
  );
  assert.throws(
    () =>
      verifyRekorEntry(entry, {
        expectedEnvelopeSha256: envSha,
        expectedPayloadSha256: paySha,
        expectedVerifierPemB64: Buffer.from("WRONG").toString("base64"),
        rekorPublicKeyPem: pubPem,
      }),
    /verifier PEM/
  );
});

test("CLI rejects malformed origins instead of silently falling back to production", () => {
  const cliPath = resolve(dirname(fileURLToPath(import.meta.url)), "..", "bin", "candlefish-sounding.mjs");
  assert.throws(
    () => execFileSync(process.execPath, [cliPath, "verify", "candlefish.ai"], { stdio: "pipe" }),
    (err) => err.status === 2 && String(err.stderr).includes("Invalid origin URL")
  );
  assert.throws(
    () => execFileSync(process.execPath, [cliPath, "solve", "http://example.com"], { stdio: "pipe" }),
    (err) => err.status === 2 && String(err.stderr).includes("Refusing unsupported origin URL")
  );
});

test("verifySite rejects DID document with substituted Ed25519 x key despite matching kid", async () => {
  const mRaw = new Uint8Array(32).fill(1);
  const oRaw = new Uint8Array(32).fill(2);
  const attackerRaw = new Uint8Array(32).fill(9);
  const mX = Buffer.from(mRaw).toString("base64url");
  const oX = Buffer.from(oRaw).toString("base64url");
  const attackerX = Buffer.from(attackerRaw).toString("base64url");
  const mKid = ed25519JwkThumbprintFromRaw(mRaw);
  const oKid = ed25519JwkThumbprintFromRaw(oRaw);
  const origin = "https://example.test";
  const did = "did:web:example.test";
  const jwks = {
    keys: [
      { kty: "OKP", crv: "Ed25519", x: mX, kid: mKid, alg: "Ed25519", use: "sig" },
      { kty: "OKP", crv: "Ed25519", x: oX, kid: oKid, alg: "Ed25519", use: "sig" },
    ],
  };
  const tamperedDid = {
    id: did,
    verificationMethod: [
      { id: `${did}#${mKid}`, controller: did, publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: attackerX, kid: mKid } },
      { id: `${did}#${oKid}`, controller: did, publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: oX, kid: oKid } },
    ],
  };
  const facts = {
    verification: {
      keys: [
        { role: "manifest", kid: mKid },
        { role: "online", kid: oKid },
      ],
    },
  };
  const mockFetch = async (url) => {
    const map = {
      [`${origin}/.well-known/jwks.json`]: jwks,
      [`${origin}/.well-known/did.json`]: tamperedDid,
      [`${origin}/facts.json`]: facts,
    };
    if (Object.hasOwn(map, url)) {
      return new Response(JSON.stringify(map[url]), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    return new Response("not found", { status: 404 });
  };
  // The site gives nothing after its keys. What was found until then is kept, and the last check says what did not come.
  const stopped = await verifySite(origin, { skipDns: true, skipRekor: true, fetchImpl: mockFetch });
  assert.equal(stopped.ok, false);
  assert.equal(stopped.checks.find((c) => c.name.includes("DID document agrees"))?.ok, false);
  assert.match(stopped.checks.at(-1).detail, /^HTTP 404 from https:\/\/example\.test\/manifest\.json/);
  let captured = null;
  const mockFetchFull = async (url) => {
    if (url.endsWith("/manifest.json")) {
      return new Response(JSON.stringify({ size: 0, root: "00".repeat(32), sth: "a.b.c", entries: [], history: [] }), { status: 200 });
    }
    if (url.endsWith("/assets.json")) {
      return new Response(JSON.stringify({ entries: [], digest: "", statement: "a.b.c" }), { status: 200 });
    }
    if (url.endsWith("/anchor.json")) {
      return new Response(JSON.stringify({}), { status: 200 });
    }
    if (url.endsWith("/soundings.json")) {
      return new Response(JSON.stringify({ size: 0, root: "", checkpoint: "a.b.c", entries: [] }), { status: 200 });
    }
    if (url.endsWith("/mcp")) {
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { structuredContent: { ok: false } } }), { status: 200 });
    }
    return mockFetch(url);
  };
  captured = await verifySite(origin, { skipDns: true, skipRekor: true, fetchImpl: mockFetchFull });
  const didCheck = captured.checks.find((c) => c.name.includes("DID document agrees"));
  assert.equal(didCheck?.ok, false, "tampered DID publicKeyJwk.x must fail DID agreement check");
});

test("solveChallenge solves difficulty-8 challenge with both canonical challenge and legacy token fields", async () => {
  const MORSE = {
    A: ".-", B: "-...", C: "-.-.", D: "-..", E: ".", F: "..-.", G: "--.", H: "....",
    I: "..", J: ".---", K: "-.-", L: ".-..", M: "--", N: "-.", O: "---", P: ".--.",
    Q: "--.-", R: ".-.", S: "...", T: "-", U: "..-", V: "...-", W: ".--", X: "-..-",
    Y: "-.--", Z: "--..",
    0: "-----", 1: ".----", 2: "..---", 3: "...--", 4: "....-",
    5: ".....", 6: "-....", 7: "--...", 8: "---..", 9: "----.",
  };
  const callsign = "CANDLEFISH01";
  const keyingMs = [];
  for (let c = 0; c < callsign.length; c++) {
    const code = MORSE[callsign[c]];
    for (let s = 0; s < code.length; s++) {
      keyingMs.push(code[s] === "-" ? 450 : 150);
      if (!(c === callsign.length - 1 && s === code.length - 1)) {
        keyingMs.push(s === code.length - 1 ? 450 : 150);
      }
    }
  }
  const plain = new Uint8Array(49);
  plain.set(utf8Bytes(callsign), 0);
  plain[12] = 0; // generations = 96
  plain.set(hexToBytes("000102030405060708090a0b0c0d0e0f"), 13);
  plain.set(new Uint8Array([0, 0, 0, 0]), 29); // leaf 0
  plain.set(new Uint8Array(16), 33); // zero salt

  let S = 0x123456789an;
  const M = 0x800000002dn;
  const bits = [];
  for (let i = 0; i < plain.length * 8; i++) {
    const b = Number(S & 1n);
    bits.push(b);
    S >>= 1n;
    if (b) S ^= M;
  }
  const cipher = new Uint8Array(plain.length);
  for (let i = 0; i < plain.length; i++) {
    let kb = 0;
    for (let b = 0; b < 8; b++) kb = (kb << 1) | bits[i * 8 + b];
    cipher[i] = plain[i] ^ kb;
  }

  const baseChallenge = {
    manifest_root: "00".repeat(32),
    manifest_size: 1,
    difficulty: 8,
    beacon: { unit: "ms", starts: "on", keying_ms: keyingMs },
    stream_hex: bytesToHex(cipher),
  };
  const docBytes = utf8Bytes("example");
  const fetchDoc = async (leafIndex) => {
    assert.equal(leafIndex, 0);
    return { docBytes, auditPath: [] };
  };

  for (const field of ["challenge", "token"]) {
    const jws = `eyJhbGciOiJFZDI1NTE5In0.eyJ0ZXN0IjoxfQ.${"A".repeat(86)}`;
    const solved = await solveChallenge({ ...baseChallenge, [field]: jws }, fetchDoc);
    assert.equal(solved.args.challenge, jws);
    assert.equal(solved.args.callsign, callsign);
    assert.equal(solved.args.life_hex, "052af3a0ab75f4a44456b9d45545f362bfb102ddeb1f09b446701e72216c910c");
    assert.equal(solved.args.k_hex, "82aeedeca0ff32eecbbdc620df6b7053d3c47c7ab1f2bf48040b909c1a6ffa09");
    assert.match(solved.args.pk_hex, /^[0-9a-f]{64}$/);
    assert.match(solved.args.ctr_hex, /^[0-9a-f]{16}$/);
    assert.match(solved.args.sig_hex, /^[0-9a-f]{128}$/);
    // Verify presentation signing works with the generated solver keyPair
    const nonce = soundingIntroduceNonce({ agent_name: "Test", contact: "ops@example.com", message: "Hi" });
    const pres = await signPresentation(solved.keyPair.privateKey, jws, "https://candlefish.ai/mcp#sounding_introduce", nonce);
    assert.equal(pres.split(".").length, 3);
  }
});

test("DNS TXT cf2-pq and cf2-roles pin parsing and v3 introduce nonce domain separation", () => {
  const k = (ch) => b64urlEncode(new Uint8Array(32).fill(ch.charCodeAt(0)));
  const pins = parseDnsPins([
    [`v=cf1; manifest=${k("A")}; online=${k("B")}`],
    [`v=cf2-pq; manifest_pq=${k("C")}; online_pq=${k("D")}; log_pq=${k("E")}; assets_pq=${k("F")}`],
    [`v=cf2-roles; log=${k("G")}; assets=${k("H")}; challenge=${k("I")}`],
  ]);
  assert.equal(pins.cf1?.manifest, k("A"));
  assert.equal(pins.cf1?.online, k("B"));
  assert.equal(pins.cf2Pq?.manifest_pq, k("C"));
  assert.equal(pins.cf2Pq?.online_pq, k("D"));
  assert.equal(pins.cf2Pq?.log_pq, k("E"));
  assert.equal(pins.cf2Pq?.assets_pq, k("F"));
  assert.equal(pins.cf2Roles?.log, k("G"));
  assert.equal(pins.cf2Roles?.assets, k("H"));
  assert.equal(pins.cf2Roles?.challenge, k("I"));

  const nV2 = soundingIntroduceNonce({ agent_name: "A", contact: "B", message: "C" });
  const nV3a = soundingIntroduceNonce({ agent_name: "A", contact: "B", message: "C", challenge_nonce: "nonce-1" });
  const nV3b = soundingIntroduceNonce({ agent_name: "A", contact: "B", message: "C", challenge_nonce: "nonce-2" });
  assert.notEqual(nV2, nV3a);
  assert.notEqual(nV3a, nV3b);
});

test("Zero-dependency FIPS-204 ML-DSA-65 hybrid JWS and DSSE PAE companion verification", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("this Node.js cannot verify ML-DSA-65");
  const edKp = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const edRaw = new Uint8Array(await crypto.subtle.exportKey("raw", edKp.publicKey));
  const edKid = ed25519JwkThumbprintFromRaw(edRaw);
  const edPub = await importEd25519PublicJwk({ x: b64urlEncode(edRaw) });

  const pqKp = generateKeyPairSync("ml-dsa-65");
  const pqSpki = pqKp.publicKey.export({ type: "spki", format: "der" });
  const pqRaw = new Uint8Array(pqSpki.subarray(pqSpki.length - 1952));
  const pqKid = pqJwkThumbprintFromRaw(pqRaw);
  const pqJwk = { kty: "AKP", alg: "ML-DSA-65", pub: b64urlEncode(pqRaw), kid: pqKid, use: "sig" };
  assert.deepEqual(pqPublicBytesFromJwk(pqJwk), pqRaw);
  assert.match(pqRawToSpkiPem(pqRaw), /^-----BEGIN PUBLIC KEY-----/);

  const typ = "cf-sth+jwt";
  const claims = { v: 1, iss: "did:web:example.test", root: "ab".repeat(32), sig: { policy: SIG_POLICY_V3, kids: [edKid, pqKid] } };
  const payloadB64 = b64urlEncode(utf8Bytes(canonicalJson(claims)));
  const edHdr = makeProtectedHeaderB64u(typ, edKid);
  const edSig = new Uint8Array(await crypto.subtle.sign("Ed25519", edKp.privateKey, utf8Bytes(`${edHdr}.${payloadB64}`)));
  const classical = `${edHdr}.${payloadB64}.${b64urlEncode(edSig)}`;

  const pqHdr = makePqProtectedHeaderB64u(typ, pqKid);
  const pqSig = nodeSign(null, Buffer.from(`${pqHdr}.${payloadB64}`, "utf8"), pqKp.privateKey);
  const pqToken = `${pqHdr}.${payloadB64}.${b64urlEncode(pqSig)}`;

  assert.equal(verifyPqCompactJws(pqRaw, pqHdr, payloadB64, pqToken).verifiedMath, true);
  const ok = await verifyHybridJws({
    typ,
    classical,
    pq: pqToken,
    edKey: edPub,
    edKid,
    pqPubBytes: pqRaw,
    pqKid,
    requirePolicy: SIG_POLICY_V3,
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.pqVerifiedMath, true);

  // Tampered PQ signature rejected:
  const badPq = pqToken.slice(0, -10) + (pqToken.at(-10) === "A" ? "B" : "A") + pqToken.slice(-9);
  const fail = await verifyHybridJws({
    typ,
    classical,
    pq: badPq,
    edKey: edPub,
    edKid,
    pqPubBytes: pqRaw,
    pqKid,
    requirePolicy: SIG_POLICY_V3,
  });
  assert.equal(fail.ok, false);

  // DSSE companion ML-DSA-65 PAE signature verified & tamper rejected:
  const payloadBytes = utf8Bytes(canonicalJson({ v: 1, root: "ab".repeat(32) }));
  const envelope = { payloadType: MANIFEST_ANCHOR_PAYLOAD_TYPE, payload: b64Encode(payloadBytes), signatures: [{ sig: "AA==" }] };
  const pae = dssePae(MANIFEST_ANCHOR_PAYLOAD_TYPE, payloadBytes);
  const dssePqSig = b64Encode(nodeSign(null, Buffer.from(pae), pqKp.privateKey));
  assert.equal(verifyDssePq(pqRaw, MANIFEST_ANCHOR_PAYLOAD_TYPE, envelope, dssePqSig).verifiedMath, true);
  const tamperedDssePq = (dssePqSig.startsWith("A") ? "B" : "A") + dssePqSig.slice(1);
  assert.equal(verifyDssePq(pqRaw, MANIFEST_ANCHOR_PAYLOAD_TYPE, envelope, tamperedDssePq).ok, false);

  // Fail closed when ML-DSA-65 is unavailable on the machine:
  const pqUnavail = verifyPqCompactJws(pqRaw, pqHdr, payloadB64, pqToken, { mlDsa65Supported: false });
  assert.equal(pqUnavail.ok, false);
  assert.equal(pqUnavail.verifiedMath, false);
  assert.equal(pqUnavail.error, "ml_dsa_65_unavailable");
  assert.match(pqUnavail.reason, /Node\.js 24\.7.*OpenSSL 3\.5/i);

  const hybUnavail = await verifyHybridJws({
    typ,
    classical,
    pq: pqToken,
    edKey: edPub,
    edKid,
    pqPubBytes: pqRaw,
    pqKid,
    requirePolicy: SIG_POLICY_V3,
    mlDsa65Supported: false,
  });
  assert.equal(hybUnavail.ok, false);
  assert.equal(hybUnavail.error, "ml_dsa_65_unavailable");
  assert.match(hybUnavail.reason, /ML-DSA-65/);

  const dsseUnavail = verifyDssePq(pqRaw, MANIFEST_ANCHOR_PAYLOAD_TYPE, envelope, dssePqSig, { mlDsa65Supported: false });
  assert.equal(dsseUnavail.ok, false);
  assert.equal(dsseUnavail.verifiedMath, false);
  assert.equal(dsseUnavail.error, "ml_dsa_65_unavailable");
  assert.match(dsseUnavail.reason, /ML-DSA-65/);
});

async function buildMockV3Site({
  origin = "https://example.test",
  includeThirdSignature = false,
  thirdSignatureValue = undefined,
  includeThirdKeyInPayload = false,
  includeSlhKeysInJwks = false,
  includeSlhKeyInFacts = includeSlhKeysInJwks,
  includeCf3SlhDns = false,
  includeRelease = true,
  releaseOverrides = {},
  dnsOverrides = {},
  earlierHeads = [],
  headTime = (now) => now,
} = {}) {
  const host = new URL(origin).hostname.toLowerCase().replace(/\.$/, "");
  const did = `did:web:${host}`;
  const dnsName = `_candlefish-keys.${host}`;

  async function makeEdRole() {
    const kp = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
    const x = b64urlEncode(raw);
    const kid = ed25519JwkThumbprintFromRaw(raw);
    const jwk = { kty: "OKP", crv: "Ed25519", x, kid, alg: "Ed25519", use: "sig" };
    return { kp, raw, x, kid, jwk };
  }

  // On a Node without ML-DSA-65 the second keys and signatures only have the right length: there, nothing may pass on them.
  const native = isNativeMlDsa65Supported();
  const pqSign = (bytes, key) => (native ? nodeSign(null, Buffer.from(bytes), key) : randomBytes(3309));
  function makePqRole() {
    const kp = native ? generateKeyPairSync("ml-dsa-65") : {};
    const spki = native ? kp.publicKey.export({ type: "spki", format: "der" }) : randomBytes(1952);
    const raw = new Uint8Array(spki.subarray(spki.length - 1952));
    const pub = b64urlEncode(raw);
    const kid = pqJwkThumbprintFromRaw(raw);
    const jwk = { kty: "AKP", alg: "ML-DSA-65", pub, kid, use: "sig" };
    return { kp, raw, pub, kid, jwk };
  }

  const ed = {
    manifest: await makeEdRole(),
    online: await makeEdRole(),
    log: await makeEdRole(),
    assets: await makeEdRole(),
    challenge: await makeEdRole(),
  };
  const pq = {
    manifest: makePqRole(),
    online: makePqRole(),
    log: makePqRole(),
    assets: makePqRole(),
  };

  const needsSlh = includeThirdSignature || includeThirdKeyInPayload || includeSlhKeysInJwks || includeSlhKeyInFacts || includeCf3SlhDns;
  const needsSlhSignature = includeThirdSignature && thirdSignatureValue === undefined;
  const slhKeys = needsSlhSignature ? nativeSlhTestKeys() : null;
  if (needsSlhSignature && !slhKeys) throw new Error("SLH test requires native key generation and JWK export/import");
  // Metadata-only negative cases do not need a generated key or signature.
  const slhPubRaw = needsSlh ? slhKeys?.raw ?? Buffer.alloc(32) : null;
  const slhPub = slhPubRaw ? b64urlEncode(slhPubRaw) : null;
  const slhKid = slhPubRaw ? slhJwkThumbprintFromRaw(slhPubRaw) : null;
  const slhJwk = needsSlh ? { kty: "AKP", alg: "SLH-DSA-SHA2-128s", pub: slhPub, kid: slhKid, use: "sig" } : null;

  async function signHybrid(typ, edRole, pqRole, claimsObj) {
    const payloadB64 = b64urlEncode(utf8Bytes(canonicalJson(claimsObj)));
    const edHdr = makeProtectedHeaderB64u(typ, edRole.kid);
    const edSig = new Uint8Array(await crypto.subtle.sign("Ed25519", edRole.kp.privateKey, utf8Bytes(`${edHdr}.${payloadB64}`)));
    const classical = `${edHdr}.${payloadB64}.${b64urlEncode(edSig)}`;
    const pqHdr = makePqProtectedHeaderB64u(typ, pqRole.kid);
    const pqSig = pqSign(utf8Bytes(`${pqHdr}.${payloadB64}`), pqRole.kp.privateKey);
    const pqToken = `${pqHdr}.${payloadB64}.${b64urlEncode(pqSig)}`;
    return { classical, pqToken, payloadB64 };
  }

  async function signDsse(payloadType, edRole, pqRole, payloadObj) {
    const payloadBytes = utf8Bytes(canonicalJson(payloadObj));
    const pae = dssePae(payloadType, payloadBytes);
    const edSig = new Uint8Array(await crypto.subtle.sign("Ed25519", edRole.kp.privateKey, pae));
    const envelope = {
      payloadType,
      payload: b64Encode(payloadBytes),
      signatures: [{ keyid: edRole.kid, sig: b64Encode(edSig) }],
    };
    const pqSig = b64Encode(pqSign(pae, pqRole.kp.privateKey));
    return {
      envelope,
      envelope_sha256: sha256Hex(utf8Bytes(canonicalJson(envelope))),
      payload_sha256: sha256Hex(payloadBytes),
      verifier_pem_b64: b64Encode(utf8Bytes(ed25519RawToSpkiPem(edRole.raw))),
      pq_signature: { alg: "ML-DSA-65", kid: pqRole.kid, sig: pqSig },
    };
  }

  const jwks = {
    keys: [ed.manifest.jwk, ed.online.jwk, ed.log.jwk, ed.assets.jwk, ed.challenge.jwk],
    pq_keys: [pq.manifest.jwk, pq.online.jwk, pq.log.jwk, pq.assets.jwk],
    sig_policy: { current: SIG_POLICY_V3 },
    ...(includeSlhKeysInJwks ? { slh_keys: [slhJwk] } : {}),
  };

  const didDoc = {
    id: did,
    verificationMethod: [
      ...[ed.manifest, ed.online, ed.log, ed.assets, ed.challenge].map((r) => ({
        id: `${did}#${r.kid}`,
        controller: did,
        publicKeyJwk: r.jwk,
      })),
      ...[pq.manifest, pq.online, pq.log, pq.assets].map((r) => ({
        id: `${did}#${r.kid}`,
        controller: did,
        publicKeyJwk: r.jwk,
      })),
    ],
  };

  const facts = {
    web: { did, origin },
    verification: {
      keys: [
        { role: "manifest", kid: ed.manifest.kid },
        { role: "online", kid: ed.online.kid },
        { role: "log", kid: ed.log.kid },
        { role: "assets", kid: ed.assets.kid },
        { role: "challenge", kid: ed.challenge.kid },
      ],
      ...(includeSlhKeyInFacts ? { third_keys: [{ role: "manifest", alg: "SLH-DSA-SHA2-128s", kid: slhKid }] } : {}),
      second_keys: [
        { role: "manifest", alg: "ML-DSA-65", kid: pq.manifest.kid },
        { role: "online", alg: "ML-DSA-65", kid: pq.online.kid },
        { role: "log", alg: "ML-DSA-65", kid: pq.log.kid },
        { role: "assets", alg: "ML-DSA-65", kid: pq.assets.kid },
      ],
    },
  };
  const indexHtmlBytes = utf8Bytes("<!doctype html><title>example</title>");
  const assetEntries = [
    { len: indexHtmlBytes.length, path: "/index.html", sha256: sha256Hex(indexHtmlBytes), type: "text/html; charset=utf-8" },
  ];
  const assetsDigest = sha256Hex(utf8Bytes(canonicalJson(assetEntries)));

  const factsText = JSON.stringify(facts);
  const factsBytes = utf8Bytes(factsText);
  const factsDigestBytes = sha256(factsBytes);
  const factsSha = bytesToHex(factsDigestBytes);

  let releaseSignedBytes = null;
  let releaseServedBytes = null;
  let releaseSignedDigestBytes = null;
  let releaseSignedSha = null;
  if (includeRelease) {
    const releaseObj =
      releaseOverrides.rawBody !== undefined
        ? null
        : {
            v: 1,
            ...(releaseOverrides.omitIssuer ? {} : { issuer: releaseOverrides.issuer ?? did }),
            files:
              releaseOverrides.files !== undefined
                ? releaseOverrides.files
                : {
                    count: releaseOverrides.count !== undefined ? releaseOverrides.count : assetEntries.length,
                    digest: releaseOverrides.digest !== undefined ? releaseOverrides.digest : assetsDigest,
                    list: `${origin}/assets.json`,
                  },
          };
    const signedText = releaseOverrides.rawBody !== undefined ? releaseOverrides.rawBody : `${JSON.stringify(releaseObj, null, 2)}\n`;
    releaseSignedBytes = utf8Bytes(signedText);
    releaseServedBytes =
      releaseOverrides.servedBody !== undefined ? utf8Bytes(releaseOverrides.servedBody) : releaseSignedBytes;
    releaseSignedDigestBytes = sha256(releaseSignedBytes);
    releaseSignedSha = bytesToHex(releaseSignedDigestBytes);
  }

  const manifestEntries = [
    { len: factsBytes.length, path: "/facts.json", sha256: factsSha, type: "application/json; charset=utf-8" },
    ...(includeRelease
      ? [{ len: releaseSignedBytes.length, path: "/release.json", sha256: releaseSignedSha, type: "application/json; charset=utf-8" }]
      : []),
  ];
  const manifestLeafHashes = manifestEntries.map((e) => merkleLeafHash(utf8Bytes(canonicalJson(e))));
  const manifestRoot = bytesToHex(merkleTreeHead(manifestLeafHashes));
  const now = Math.floor(Date.now() / 1000);
  const history = await Promise.all(
    earlierHeads.map(async (claims) =>
      (await signHybrid("cf-sth+jwt", ed.manifest, pq.manifest, { v: 1, iss: did, root: "00".repeat(32), size: 1, ...claims(now) })).classical
    )
  );
  const sthClaims = {
    v: 1,
    iss: did,
    root: manifestRoot,
    size: manifestEntries.length,
    iat: headTime(now),
    ...(needsSlh ? { history_sha256: b64urlEncode(sha256(utf8Bytes(canonicalJson(history)))) } : {}),
    sig: { policy: SIG_POLICY_V3, kids: [ed.manifest.kid, pq.manifest.kid] },
    ...(includeThirdKeyInPayload ? { sig_slh: { alg: "SLH-DSA-SHA2-128s", kid: slhKid } } : {}),
  };
  const sthSigned = await signHybrid("cf-sth+jwt", ed.manifest, pq.manifest, sthClaims);
  let defaultSthSlh;
  if (needsSlhSignature) {
    const slhHdr = makeProtectedHeaderB64u("cf-sth+jwt", slhKid, "SLH-DSA-SHA2-128s");
    defaultSthSlh = `${slhHdr}.${sthSigned.payloadB64}.${b64urlEncode(nodeSign(null, Buffer.from(`${slhHdr}.${sthSigned.payloadB64}`), slhKeys.privateKey))}`;
  }
  const manifest = {
    v: 1,
    issuer: did,
    iat: needsSlh ? headTime(now) : now,
    size: manifestEntries.length,
    root: manifestRoot,
    entries: manifestEntries,
    history,
    sth: sthSigned.classical,
    sth_pq: sthSigned.pqToken,
    ...(includeThirdSignature ? { sth_slh: thirdSignatureValue !== undefined ? thirdSignatureValue : defaultSthSlh } : {}),
  };

  const assetsSigned = await signHybrid("cf-assets+jwt", ed.assets, pq.assets, {
    v: 1,
    iss: did,
    count: assetEntries.length,
    digest: assetsDigest,
    iat: now,
    sig: { policy: SIG_POLICY_V3, kids: [ed.assets.kid, pq.assets.kid] },
  });
  const assets = {
    entries: assetEntries,
    digest: assetsDigest,
    statement: assetsSigned.classical,
    statement_pq: assetsSigned.pqToken,
  };

  const logEntries = [
    { seq: 0, jti: "jti-0", iat: now - 10 },
    { seq: 1, jti: "jti-1", iat: now - 5 },
  ];
  const logLeafHashes = logEntries.map((e) => merkleLeafHash(utf8Bytes(canonicalJson(e))));
  const logFirstRoot = bytesToHex(merkleTreeHead(logLeafHashes.slice(0, 1)));
  const logRoot = bytesToHex(merkleTreeHead(logLeafHashes));
  /** The log as it was when it had `size` entries, signed. */
  const logAt = async (size) => {
    const root = bytesToHex(merkleTreeHead(logLeafHashes.slice(0, size)));
    const signed = await signHybrid("cf-log+jwt", ed.log, pq.log, {
      v: 1,
      iss: did,
      size,
      root,
      iat: now,
      sig: { policy: SIG_POLICY_V3, kids: [ed.log.kid, pq.log.kid] },
    });
    return { size, root, checkpoint: signed.classical, checkpoint_pq: signed.pqToken, entries: logEntries.slice(0, size) };
  };
  const soundings = await logAt(logEntries.length);

  const anchor = {
    manifest_anchor: await signDsse(MANIFEST_ANCHOR_PAYLOAD_TYPE, ed.manifest, pq.manifest, {
      v: 1,
      iss: did,
      root: manifest.root,
      size: manifest.size,
      sth_sha256: sha256Hex(utf8Bytes(manifest.sth)),
    }),
    sounding_log_anchor: await signDsse(LOG_ANCHOR_PAYLOAD_TYPE, ed.log, pq.log, {
      v: 1,
      iss: did,
      size: soundings.size,
      root: soundings.root,
      checkpoint_sha256: sha256Hex(utf8Bytes(soundings.checkpoint)),
    }),
  };

  const chNonce = b64urlEncode(new Uint8Array(16).fill(7));
  const chHdr = makeProtectedHeaderB64u("cf-nonce+jwt", ed.challenge.kid);
  const chPayload = b64urlEncode(
    utf8Bytes(
      canonicalJson({
        v: 1,
        iss: did,
        aud: `${origin}/mcp#descent_begin`,
        iat: now,
        exp: now + 120,
        n: chNonce,
        mac: b64urlEncode(new Uint8Array(32).fill(9)),
      })
    )
  );
  const chSig = new Uint8Array(await crypto.subtle.sign("Ed25519", ed.challenge.kp.privateKey, utf8Bytes(`${chHdr}.${chPayload}`)));
  const challengeToken = `${chHdr}.${chPayload}.${b64urlEncode(chSig)}`;

  const cryptography = {
    inventory: includeSlhKeysInJwks ? 10 : 4,
    algorithms: [
      ...(includeSlhKeysInJwks ? [{ id: "slh-dsa-sha2-128s@1", status: "in_use" }] : []),
      { id: "ml-dsa-65@2", status: "in_use" },
      { id: "wesolowski-vdf-rsa2048@1", status: "in_use" },
      { id: "argon2id@1", status: "in_use" },
      { id: "hmac-sha-256@1", status: "in_use" },
      { id: "ml-dsa-65@1", status: "retired" },
      { id: "scrypt@1", status: "retired" },
    ],
    keys: { published: [...Array.from({ length: 9 }, (_, i) => ({ index: i })), ...(includeSlhKeysInJwks ? [{ role: "manifest", algorithm: "slh-dsa-sha2-128s@1", kid: slhKid }] : [])] },
  };

  // Build valid sounding_test_vector bound to manifest leaf 0 (/facts.json).
  const MORSE = {
    A: ".-", B: "-...", C: "-.-.", D: "-..", E: ".", F: "..-.", G: "--.", H: "....",
    I: "..", J: ".---", K: "-.-", L: ".-..", M: "--", N: "-.", O: "---", P: ".--.",
    Q: "--.-", R: ".-.", S: "...", T: "-", U: "..-", V: "...-", W: ".--", X: "-..-",
    Y: "-.--", Z: "--..",
    0: "-----", 1: ".----", 2: "..---", 3: "...--", 4: "....-",
    5: ".....", 6: "-....", 7: "--...", 8: "---..", 9: "----.",
  };
  const callsign = "CANDLEFISH01";
  const keyingMs = [];
  for (let c = 0; c < callsign.length; c++) {
    const code = MORSE[callsign[c]];
    for (let s = 0; s < code.length; s++) {
      keyingMs.push(code[s] === "-" ? 450 : 150);
      if (!(c === callsign.length - 1 && s === code.length - 1)) {
        keyingMs.push(s === code.length - 1 ? 450 : 150);
      }
    }
  }
  const plainInstr = new Uint8Array(49);
  plainInstr.set(utf8Bytes(callsign), 0);
  plainInstr[12] = 0;
  plainInstr.set(hexToBytes("000102030405060708090a0b0c0d0e0f"), 13);
  plainInstr.set(new Uint8Array([0, 0, 0, 0]), 29);
  plainInstr.set(new Uint8Array(16), 33);
  let lfsr = 0x123456789an;
  const lfsrMask = 0x800000002dn;
  const lfsrBits = [];
  for (let i = 0; i < plainInstr.length * 8; i++) {
    const b = Number(lfsr & 1n);
    lfsrBits.push(b);
    lfsr >>= 1n;
    if (b) lfsr ^= lfsrMask;
  }
  const stream = new Uint8Array(plainInstr.length);
  for (let i = 0; i < plainInstr.length; i++) {
    let kb = 0;
    for (let b = 0; b < 8; b++) kb = (kb << 1) | lfsrBits[i * 8 + b];
    stream[i] = plainInstr[i] ^ kb;
  }
  const vecChallenge = {
    ok: true,
    test_only: true,
    manifest_root: manifestRoot,
    manifest_size: manifestEntries.length,
    difficulty: 4,
    beacon: { unit: "ms", starts: "on", keying_ms: keyingMs },
    stream_hex: bytesToHex(stream),
    challenge: `eyJhbGciOiJFZDI1NTE5In0.eyJ0ZXN0IjoxfQ.${"A".repeat(86)}`,
  };
  const solvedVec = await solveChallenge(vecChallenge, async () => ({
    docBytes: factsBytes,
    auditPath: merkleAuditPath(0, manifestLeafHashes).map(bytesToHex),
  }));
  const soundingTestVector = {
    ...vecChallenge,
    submission: solvedVec.args,
  };

  const baseTxtRecords = [
    `v=cf1; manifest=${ed.manifest.kid}; online=${ed.online.kid}`,
    `v=cf2-pq; manifest_pq=${pq.manifest.kid}; online_pq=${pq.online.kid}; log_pq=${pq.log.kid}; assets_pq=${pq.assets.kid}`,
    `v=cf2-roles; log=${ed.log.kid}; assets=${ed.assets.kid}; challenge=${ed.challenge.kid}`,
    ...(includeCf3SlhDns ? [`v=cf3-slh; manifest_slh=${slhKid}`] : []),
  ];

  function buildDohResponse(resolverKey, quoteStyle) {
    const cfg = dnsOverrides[resolverKey] || {};
    if (cfg.throwError) throw new Error(cfg.throwError);
    if (cfg.httpStatus) return new Response("error", { status: cfg.httpStatus });
    const records = cfg.txtRecords || baseTxtRecords;
    const ownerName = quoteStyle === "google" ? `${dnsName}.` : dnsName;
    const answers = records.map((txt) => {
      let data = txt;
      if (cfg.splitTxt && txt.length > 30) {
        data = `"${txt.slice(0, 30)}" "${txt.slice(30)}"`;
      } else if (quoteStyle === "cloudflare") {
        data = `"${txt}"`;
      }
      return { name: ownerName, type: 16, TTL: 300, data };
    });
    if (cfg.includeRrsig !== false) {
      answers.push({ name: ownerName, type: 46, TTL: 300, data: "TXT 13 3 300 1800000000 1790000000 1 example.test. AA==" });
    }
    const payload = {
      Status: cfg.status ?? 0,
      TC: cfg.tc ?? false,
      RD: true,
      RA: true,
      AD: cfg.ad ?? true,
      CD: cfg.cd ?? false,
      Answer: answers,
    };
    return new Response(JSON.stringify(payload), { status: 200, headers: { "Content-Type": "application/dns-json" } });
  }

  function handleMcp(body) {
    const tool = body?.params?.name;
    let structuredContent = { ok: false };
    if (tool === "manifest_proof") {
      structuredContent = {
        ok: true,
        index: 0,
        size: manifestEntries.length,
        audit_path: merkleAuditPath(0, manifestLeafHashes).map(bytesToHex),
      };
    } else if (tool === "soundings_proof") {
      structuredContent = {
        ok: true,
        index: 1,
        size: logEntries.length,
        entry: logEntries[1],
        audit_path: merkleAuditPath(1, logLeafHashes).map(bytesToHex),
      };
    } else if (tool === "soundings_head") {
      structuredContent = {
        ok: true,
        size: logEntries.length,
        root: logRoot,
        consistency: {
          first_root: logFirstRoot,
          consistency_path: [bytesToHex(logLeafHashes[1])],
        },
      };
    } else if (tool === "soundings_entries") {
      structuredContent = { ok: true, entries: [logEntries[0]] };
    } else if (tool === "presentation_challenge") {
      structuredContent = {
        ok: true,
        purpose: body.params.arguments?.purpose || "descent_begin",
        nonce: chNonce,
        challenge_token: challengeToken,
        expires_at: now + 120,
      };
    } else if (tool === "sounding_test_vector") {
      structuredContent = soundingTestVector;
    }
    return { jsonrpc: "2.0", id: body?.id ?? 1, result: { structuredContent } };
  }

  const fetchImpl = async (url, init = {}) => {
    const s = String(url);
    if (s.startsWith("https://cloudflare-dns.com/dns-query")) {
      return buildDohResponse("cloudflare", "cloudflare");
    }
    if (s.startsWith("https://dns.google/resolve")) {
      return buildDohResponse("google", "google");
    }
    if (s === `${origin}/.well-known/jwks.json`) {
      return new Response(JSON.stringify(jwks), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (s === `${origin}/.well-known/did.json`) {
      return new Response(JSON.stringify(didDoc), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (s === `${origin}/facts.json`) {
      return new Response(factsText, {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          ETag: `"${factsSha}"`,
          "Repr-Digest": `sha-256=:${b64Encode(factsDigestBytes)}:`,
        },
      });
    }
    if (includeRelease && s === `${origin}/release.json`) {
      const servedDigestBytes = sha256(releaseServedBytes);
      const servedSha = bytesToHex(servedDigestBytes);
      return new Response(releaseServedBytes, {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          ETag: `"${servedSha}"`,
          "Repr-Digest": `sha-256=:${b64Encode(servedDigestBytes)}:`,
        },
      });
    }
    if (s === `${origin}/manifest.json`) {
      return new Response(JSON.stringify(manifest), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (s === `${origin}/assets.json`) {
      return new Response(JSON.stringify(assets), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (s === `${origin}/index.html`) {
      return new Response(indexHtmlBytes, { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" } });
    }
    if (s === `${origin}/anchor.json`) {
      return new Response(JSON.stringify(anchor), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (s === `${origin}/soundings.json`) {
      return new Response(JSON.stringify(soundings), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (s === `${origin}/cryptography.json`) {
      return new Response(JSON.stringify(cryptography), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (s === `${origin}/mcp`) {
      const body = JSON.parse(init.body || "{}");
      return new Response(JSON.stringify(handleMcp(body)), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    return new Response("not found", { status: 404 });
  };

  const pinnedKeyset = {
    [host]: {
      ed25519: {
        manifest: ed.manifest.kid,
        online: ed.online.kid,
        log: ed.log.kid,
        assets: ed.assets.kid,
        challenge: ed.challenge.kid,
      },
      ml_dsa_65: {
        manifest: pq.manifest.kid,
        online: pq.online.kid,
        log: pq.log.kid,
        assets: pq.assets.kid,
      },
      ...(includeSlhKeysInJwks ? { slh_dsa_sha2_128s: { manifest: slhKid } } : {}),
    },
  };

  return { origin, host, ed, pq, slhKid, jwks, facts, manifest, assets, anchor, logAt, pinnedKeyset, fetchImpl, handleMcp };
}

test("parseDohTxtData and parseDnsPins handle quoting, split TXT strings, v=cf3-slh, duplicates, and malformed records", () => {
  const k = (ch) => b64urlEncode(new Uint8Array(32).fill(ch.charCodeAt(0)));
  assert.equal(parseDohTxtData(`v=cf1; manifest=${k("A")}; online=${k("B")}`), `v=cf1; manifest=${k("A")}; online=${k("B")}`);
  assert.equal(parseDohTxtData(`"v=cf1; manifest=${k("A")}; online=${k("B")}"`), `v=cf1; manifest=${k("A")}; online=${k("B")}`);
  assert.equal(
    parseDohTxtData(`"v=cf1; manifest=${k("A")}; " "online=${k("B")}"`),
    `v=cf1; manifest=${k("A")}; online=${k("B")}`
  );
  assert.equal(parseDohTxtData('"unclosed'), null);
  assert.equal(parseDohTxtData('"ok" trailing'), null);

  const pins = parseDnsPins([
    `v=cf1; manifest=${k("A")}; online=${k("B")}`,
    `v=cf3-slh; manifest_slh=${k("Z")}`,
    "v=spf1 -all",
  ]);
  assert.equal(pins.cf1?.manifest, k("A"));
  assert.equal(pins.cf3Slh?.manifest_slh, k("Z"));
  assert.deepEqual(pins.duplicates, []);
  assert.deepEqual(pins.malformed, ["unknown or malformed record"]);

  const dup = parseDnsPins([
    `v=cf1; manifest=${k("A")}; online=${k("B")}`,
    `v=cf1; manifest=${k("C")}; online=${k("D")}`,
  ]);
  assert.equal(dup.cf1, null);
  assert.deepEqual(dup.duplicates, ["v=cf1"]);

  const bad = parseDnsPins(["v=cf3-slh; manifest_slh=too-short"]);
  assert.equal(bad.cf3Slh, null);
  assert.deepEqual(bad.malformed, ["v=cf3-slh"]);
});

test("resolveDnssecPins accepts equivalent quoted and unquoted resolver answers", async () => {
  const name = "_candlefish-keys.example.test";
  const pin = (n) => b64urlEncode(Buffer.alloc(32, n));
  const records = [
    `v=cf1; manifest=${pin(1)}; online=${pin(2)}`,
    `v=cf2-pq; manifest_pq=${pin(3)}; online_pq=${pin(4)}; log_pq=${pin(5)}; assets_pq=${pin(6)}`,
    `v=cf2-roles; log=${pin(7)}; assets=${pin(8)}; challenge=${pin(9)}`,
    `v=cf3-slh; manifest_slh=${pin(10)}`,
  ];
  for (const split of [false, true]) {
    const fetchImpl = async (url) => {
      const quoted = new URL(url).hostname === "cloudflare-dns.com";
      return Response.json({
        Status: 0, AD: true, CD: false,
        Answer: records.map((record) => ({
          name: quoted ? name : `${name}.`, type: 16,
          data: quoted ? (split ? `"${record.slice(0, 25)}" "${record.slice(25)}"` : `"${record}"`) : record,
        })),
      });
    };
    const result = await resolveDnssecPins(name, { fetchImpl });
    assert.equal(result.ok, true, result.reason);
    assert.equal(result.pins.cf3Slh.manifest_slh, pin(10));
    for (const response of result.results) assert.deepEqual(response.txtRecords, records);
  }
});

test("resolveDnssecPins reports disagreement between different valid canonical pins", async () => {
  const name = "_candlefish-keys.example.test";
  const pin = (n) => b64urlEncode(Buffer.alloc(32, n));
  const fetchImpl = async (url) => Response.json({
    Status: 0, AD: true, CD: false,
    Answer: [{ name, type: 16, data: `v=cf1; manifest=${pin(new URL(url).hostname === "cloudflare-dns.com" ? 1 : 2)}; online=${pin(3)}` }],
  });
  const result = await resolveDnssecPins(name, { fetchImpl });
  assert.equal(result.ok, false);
  assert.match(result.reason, /disagreed/);
  assert.equal(result.results.length, 2);
  for (const response of result.results) {
    assert.equal(response.ok, true);
    assert.deepEqual(response.pins.malformed, []);
  }
});

test("a second signature never passes on its shape alone, on any Node.js", () => {
  const pub = new Uint8Array(1952);
  const header = makePqProtectedHeaderB64u("cf-sth+jwt", pqJwkThumbprintFromRaw(pub));
  const payload = b64urlEncode(utf8Bytes("{}"));
  const res = verifyPqCompactJws(pub, header, payload, `${header}.${payload}.${b64urlEncode(new Uint8Array(3309))}`);
  assert.deepEqual([res.ok, res.verifiedMath], [false, false]);
  if (!isNativeMlDsa65Supported()) assert.equal(res.error, "ml_dsa_65_unavailable");
});

test("verifySite fails closed without ML-DSA-65 support and explains why", async () => {
  const site = await buildMockV3Site();

  // Positive control with native ML-DSA-65:
  if (isNativeMlDsa65Supported()) {
    const pass = await verifySite(site.origin, { skipRekor: true, fetchImpl: site.fetchImpl });
    assert.equal(pass.ok, true, JSON.stringify(pass.checks.filter((c) => !c.ok), null, 2));
    assert.deepEqual(pass.notes, [unknownSiteKeysNote("example.test")]);
  }

  // The same site must fail and state why: on a Node that is told it has no ML-DSA-65, and on one that has none.
  const fail = await verifySite(site.origin, {
    skipRekor: true,
    fetchImpl: site.fetchImpl,
    ...(isNativeMlDsa65Supported() ? { mlDsa65Supported: false } : {}),
  });
  assert.equal(fail.ok, false);
  const capCheck = fail.checks.find((c) => c.name.includes("Native FIPS-204 ML-DSA-65 verifier available"));
  assert.equal(capCheck?.ok, false);
  assert.match(capCheck?.detail || "", /Node\.js 24\.7.*OpenSSL 3\.5/i);

  for (const label of [
    "Manifest STH verifies",
    "Page asset statement",
    "/anchor.json manifest DSSE",
    "Public Sounding log dual-signed checkpoint",
    "/anchor.json sounding log DSSE",
  ]) {
    const check = fail.checks.find((c) => c.name.includes(label));
    assert.equal(check?.ok, false, `${label} must fail when ML-DSA-65 is unavailable`);
    assert.match(check?.detail || "", /ML-DSA-65/i, `${label} must state why it failed`);
  }
  assert.equal(
    fail.checks.some((c) => /structural/i.test(c.detail || "")),
    false,
    "verifier must never claim structural-only pass"
  );
});

test("verifySite checks DNSSEC AD=true across two resolvers and reports unsigned, unreachable, or disagreeing answers", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("this Node.js cannot verify ML-DSA-65");

  // Split TXT strings + AD=true on both Cloudflare and Google pass:
  const okSite = await buildMockV3Site({
    dnsOverrides: {
      cloudflare: { splitTxt: true },
      google: { splitTxt: false },
    },
  });
  const okRes = await verifySite(okSite.origin, { skipRekor: true, fetchImpl: okSite.fetchImpl });
  assert.equal(okRes.ok, true, JSON.stringify(okRes.checks.filter((c) => !c.ok), null, 2));
  const okDnssec = okRes.checks.find((c) => c.name.includes("DNSSEC validation"));
  assert.equal(okDnssec?.ok, true);
  assert.match(okDnssec?.detail || "", /Cloudflare AD=true.*Google AD=true/);

  // Unsigned response (AD=false on one resolver) fails DNSSEC and does not emit passing pin checks:
  const adFalseSite = await buildMockV3Site({
    dnsOverrides: { cloudflare: { ad: false } },
  });
  const adFalseRes = await verifySite(adFalseSite.origin, { skipRekor: true, fetchImpl: adFalseSite.fetchImpl });
  assert.equal(adFalseRes.ok, false);
  const adFalseCheck = adFalseRes.checks.find((c) => c.name.includes("DNSSEC validation"));
  assert.equal(adFalseCheck?.ok, false);
  assert.match(adFalseCheck?.detail || "", /Cloudflare.*AD=false/i);
  assert.equal(
    adFalseRes.checks.some((c) => c.name.includes("DNS TXT _candlefish-keys pin (v=cf1)")),
    false
  );

  // CD=true (checking disabled) fails even if AD=true:
  const cdTrueSite = await buildMockV3Site({
    dnsOverrides: { google: { ad: true, cd: true } },
  });
  const cdTrueRes = await verifySite(cdTrueSite.origin, { skipRekor: true, fetchImpl: cdTrueSite.fetchImpl });
  assert.equal(cdTrueRes.ok, false);
  assert.match(
    cdTrueRes.checks.find((c) => c.name.includes("DNSSEC validation"))?.detail || "",
    /CD=true/
  );

  // Unreachable resolver fails and states plainly that DNSSEC could not be checked:
  const unreachableSite = await buildMockV3Site({
    dnsOverrides: { google: { throwError: "connect ECONNREFUSED" } },
  });
  const unreachableRes = await verifySite(unreachableSite.origin, { skipRekor: true, fetchImpl: unreachableSite.fetchImpl });
  assert.equal(unreachableRes.ok, false);
  const unreachableCheck = unreachableRes.checks.find((c) => c.name.includes("DNSSEC validation"));
  assert.equal(unreachableCheck?.ok, false);
  assert.match(unreachableCheck?.detail || "", /Could not check DNSSEC from two resolvers/i);
  assert.match(unreachableCheck?.detail || "", /Google.*ECONNREFUSED/);

  // HTTP 503 on a resolver also reports that DNSSEC could not be checked:
  const httpErrSite = await buildMockV3Site({
    dnsOverrides: { cloudflare: { httpStatus: 503 } },
  });
  const httpErrRes = await verifySite(httpErrSite.origin, { skipRekor: true, fetchImpl: httpErrSite.fetchImpl });
  assert.equal(httpErrRes.ok, false);
  assert.match(
    httpErrRes.checks.find((c) => c.name.includes("DNSSEC validation"))?.detail || "",
    /Could not check DNSSEC from two resolvers.*Cloudflare: HTTP 503/i
  );

  // Resolver disagreement uses different, canonically encoded pins on both resolvers.
  const differentPin = (n) => b64urlEncode(Buffer.alloc(32, n));
  const disagreeSite = await buildMockV3Site({
    dnsOverrides: {
      google: {
        txtRecords: [
          `v=cf1; manifest=${differentPin(1)}; online=${differentPin(9)}`,
          `v=cf2-pq; manifest_pq=${differentPin(2)}; online_pq=${differentPin(3)}; log_pq=${differentPin(4)}; assets_pq=${differentPin(5)}`,
          `v=cf2-roles; log=${differentPin(6)}; assets=${differentPin(7)}; challenge=${differentPin(8)}`,
        ],
      },
    },
  });
  const disagreeRes = await verifySite(disagreeSite.origin, { skipRekor: true, fetchImpl: disagreeSite.fetchImpl });
  assert.equal(disagreeRes.ok, false);
  assert.match(
    disagreeRes.checks.find((c) => c.name.includes("DNSSEC validation"))?.detail || "",
    /disagreed/i
  );

  // Fewer than two configured resolvers fails cleanly:
  const oneResolver = await resolveDnssecPins("_candlefish-keys.example.test", {
    fetchImpl: okSite.fetchImpl,
    resolvers: [{ name: "Cloudflare", url: "https://cloudflare-dns.com/dns-query?name={name}&type=TXT&do=1" }],
  });
  assert.equal(oneResolver.ok, false);
  assert.match(oneResolver.reason, /fewer than two/i);
});

test("verifySite and CLI verify a manifest carrying a third signature (sth_slh), and reject stripped or malformed sth_slh", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("this Node.js cannot verify ML-DSA-65");
  if (!nativeSlhTestKeys()) return t.skip("this Node.js lacks SLH-DSA key generation or JWK export/import");

  // Full three-signature release shape: sth_slh, third key in payload beside sig, slh_keys in JWKS, SLH key in facts, and v=cf3-slh in DNS.
  const threeSigFull = await buildMockV3Site({
    includeThirdSignature: true,
    includeThirdKeyInPayload: true,
    includeSlhKeysInJwks: true,
    includeSlhKeyInFacts: true,
    includeCf3SlhDns: true,
  });
  const fullRes = await verifySite(threeSigFull.origin, {
    skipRekor: true,
    fetchImpl: threeSigFull.fetchImpl,
    knownSiteKeys: threeSigFull.pinnedKeyset,
  });
  assert.equal(fullRes.ok, true, JSON.stringify(fullRes.checks.filter((c) => !c.ok), null, 2));
  assert.deepEqual(fullRes.notes, []);
  const fullFactsCheck = fullRes.checks.find((c) => c.name === "Facts bind the separate manifest SLH key");
  assert.equal(fullFactsCheck?.ok, true);
  assert.equal(fullFactsCheck?.detail, `manifest_slh=${threeSigFull.slhKid.slice(0, 12)}...`);
  assert.match(fullRes.checks.find((c) => c.name.startsWith("Cryptographic inventory"))?.name || "", /#10 or later/);

  // Missing third_keys in facts fails check #5 with the diagnostic error message.
  const missingFactsSlh = await buildMockV3Site({
    includeThirdSignature: true,
    includeThirdKeyInPayload: true,
    includeSlhKeysInJwks: true,
    includeSlhKeyInFacts: false,
    includeCf3SlhDns: true,
  });
  const missingFactsRes = await verifySite(missingFactsSlh.origin, {
    skipRekor: true,
    fetchImpl: missingFactsSlh.fetchImpl,
    knownSiteKeys: missingFactsSlh.pinnedKeyset,
  });
  assert.equal(missingFactsRes.ok, false);
  const badFactsCheck = missingFactsRes.checks.find((c) => c.name === "Facts bind the separate manifest SLH key");
  assert.equal(badFactsCheck?.ok, false);
  assert.equal(badFactsCheck?.detail, "verification.third_keys must name the published manifest key");

  // Staged rollout: sth_slh present before DNS publishes v=cf3-slh.
  const threeSigPreDns = await buildMockV3Site({
    includeThirdSignature: true,
    includeThirdKeyInPayload: true,
    includeSlhKeysInJwks: true,
    includeCf3SlhDns: false,
  });
  const preDnsRes = await verifySite(threeSigPreDns.origin, {
    skipRekor: true,
    fetchImpl: threeSigPreDns.fetchImpl,
    knownSiteKeys: threeSigPreDns.pinnedKeyset,
  });
  assert.equal(preDnsRes.ok, true, JSON.stringify(preDnsRes.checks.filter((c) => !c.ok), null, 2));
  assert.deepEqual(preDnsRes.notes, []);

  // Stripped third signature: DNS announces v=cf3-slh, but /manifest.json omits sth_slh.
  const strippedSite = await buildMockV3Site({
    includeThirdSignature: false,
    includeCf3SlhDns: true,
  });
  const strippedRes = await verifySite(strippedSite.origin, { skipRekor: true, fetchImpl: strippedSite.fetchImpl });
  assert.equal(strippedRes.ok, false);
  const strippedSth = strippedRes.checks.find((c) => c.name.includes("Manifest STH verifies"));
  assert.equal(strippedSth?.ok, false);
  assert.match(strippedSth?.detail || "", /third_signature_required/);

  // Malformed sth_slh (null or non-JWS string) fails.
  for (const badVal of [null, "", "not-a-compact-jws"]) {
    const badSite = await buildMockV3Site({
      includeThirdSignature: true,
      thirdSignatureValue: badVal,
    });
    const badRes = await verifySite(badSite.origin, { skipRekor: true, fetchImpl: badSite.fetchImpl });
    assert.equal(badRes.ok, false);
    const badSth = badRes.checks.find((c) => c.name.includes("Manifest STH verifies"));
    assert.equal(badSth?.ok, false);
    assert.match(badSth?.detail || "", /invalid_sig_slh_claim|malformed_slh_jws/);
  }

  // End-to-end CLI verifies the third signature and exits 0.
  const cliPath = resolve(dirname(fileURLToPath(import.meta.url)), "..", "bin", "candlefish-sounding.mjs");
  const server = createServer();
  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const { port } = server.address();
  const localOrigin = `http://127.0.0.1:${port}`;
  const localSite = await buildMockV3Site({
    origin: localOrigin,
    includeThirdSignature: true,
    includeThirdKeyInPayload: true,
    includeSlhKeysInJwks: true,
  });
  server.on("request", async (req, res) => {
    const chunks = [];
    for await (const ch of req) chunks.push(ch);
    const body = chunks.length ? Buffer.concat(chunks).toString("utf8") : undefined;
    const response = await localSite.fetchImpl(`${localOrigin}${req.url}`, { method: req.method, body });
    const headers = {};
    response.headers.forEach((v, k) => {
      headers[k] = v;
    });
    res.writeHead(response.status, headers);
    res.end(Buffer.from(await response.arrayBuffer()));
  });
  try {
    const { stdout } = await execFileAsync(process.execPath, [
      cliPath,
      "verify",
      localOrigin,
      "--skip-dns",
      "--skip-rekor",
    ]);
    assert.ok(stdout.includes("SLH-DSA-SHA2-128s verified"), stdout);
    assert.match(stdout, /\d+\/\d+ checks passed/);

    const { stdout: jsonOut } = await execFileAsync(process.execPath, [
      cliPath,
      "verify",
      localOrigin,
      "--skip-dns",
      "--skip-rekor",
      "--json",
    ]);
    const parsed = JSON.parse(jsonOut);
    assert.equal(parsed.ok, true);
    assert.deepEqual(parsed.notes, [unknownSiteKeysNote("127.0.0.1")]);
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
  }
});

test("verifySite and CLI bind /assets.json to offline-signed /release.json when listed, and note its absence otherwise", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("this Node.js cannot verify ML-DSA-65");

  // 1. Matching /release.json listed in /manifest.json passes with zero release notes.
  const goodSite = await buildMockV3Site({ includeRelease: true });
  const goodRes = await verifySite(goodSite.origin, {
    skipRekor: true,
    fetchImpl: goodSite.fetchImpl,
    knownSiteKeys: goodSite.pinnedKeyset,
  });
  assert.equal(goodRes.ok, true, JSON.stringify(goodRes.checks.filter((c) => !c.ok), null, 2));
  assert.deepEqual(goodRes.notes, []);
  const goodRel = goodRes.checks.find((c) => c.name.includes("/release.json"));
  assert.equal(goodRel?.ok, true);
  assert.match(goodRel?.detail || "", /^count=1 digest=[0-9a-f]{16}\.\.\.$/);

  // 2. Site without /release.json in /manifest.json passes with a plain note.
  const noRelSite = await buildMockV3Site({ includeRelease: false });
  const noRelRes = await verifySite(noRelSite.origin, {
    skipRekor: true,
    fetchImpl: noRelSite.fetchImpl,
    knownSiteKeys: noRelSite.pinnedKeyset,
  });
  assert.equal(noRelRes.ok, true, JSON.stringify(noRelRes.checks.filter((c) => !c.ok), null, 2));
  assert.equal(
    noRelRes.checks.some((c) => c.name.includes("/release.json")),
    false,
    "should not add a /release.json check when /manifest.json does not list it"
  );
  assert.deepEqual(noRelRes.notes, [NO_RELEASE_DOCUMENT_NOTE]);

  // 2b. A site known to have the document cannot go back to a signed list without it: every signature is good and it fails.
  assert.deepEqual(RELEASE_DOCUMENT_SINCE, { "candlefish.ai": "2026-12-23" });
  const putBackHost = new URL(noRelSite.origin).hostname;
  const putBackRes = await verifySite(noRelSite.origin, {
    skipRekor: true,
    fetchImpl: noRelSite.fetchImpl,
    knownSiteKeys: noRelSite.pinnedKeyset,
    releaseDocumentSince: { [putBackHost]: "2026-12-23" },
  });
  assert.equal(putBackRes.ok, false);
  assert.deepEqual(
    putBackRes.checks.filter((c) => !c.ok).map((c) => c.detail),
    [releaseMissingError("2026-12-23")],
    "nothing else fails, so nothing else would have told"
  );
  for (const origin of ["https://candlefish.ai", "https://CANDLEFISH.AI."]) {
    const older = await buildMockV3Site({ origin, includeRelease: false });
    const olderRes = await verifySite(origin, { skipRekor: true, fetchImpl: older.fetchImpl, knownSiteKeys: { "candlefish.ai": Object.values(older.pinnedKeyset)[0] } });
    assert.ok(olderRes.checks.some((c) => !c.ok && c.detail === releaseMissingError("2026-12-23")), `${origin} by default`);
  }

  // 3. Mismatched files.digest (e.g. online assets keys re-signed a tampered asset list) fails with exact message.
  const badDigestSite = await buildMockV3Site({
    includeRelease: true,
    releaseOverrides: { digest: "ff".repeat(32) },
  });
  const badDigestRes = await verifySite(badDigestSite.origin, {
    skipRekor: true,
    fetchImpl: badDigestSite.fetchImpl,
    knownSiteKeys: badDigestSite.pinnedKeyset,
  });
  assert.equal(badDigestRes.ok, false);
  const badDigestAssets = badDigestRes.checks.find((c) => c.name.includes("Page asset statement"));
  assert.equal(badDigestAssets?.ok, true, "online /assets.json check still passed under valid assets keys");
  const badDigestRel = badDigestRes.checks.find((c) => c.name.includes("/release.json"));
  assert.equal(badDigestRel?.ok, false);
  assert.equal(badDigestRel?.detail, RELEASE_MISMATCH_ERROR);

  // 4. Mismatched files.count fails with exact message even when files.digest matches.
  for (const badCount of [2, 0, "1", null]) {
    const badCountSite = await buildMockV3Site({
      includeRelease: true,
      releaseOverrides: { count: badCount },
    });
    const badCountRes = await verifySite(badCountSite.origin, {
      skipRekor: true,
      fetchImpl: badCountSite.fetchImpl,
      knownSiteKeys: badCountSite.pinnedKeyset,
    });
    assert.equal(badCountRes.ok, false);
    const badCountRel = badCountRes.checks.find((c) => c.name.includes("/release.json"));
    assert.equal(badCountRel?.ok, false);
    assert.equal(badCountRel?.detail, RELEASE_MISMATCH_ERROR);
  }

  // 5. Serving a tampered /release.json whose JSON matches /assets.json but whose bytes differ from the signed manifest fails closed.
  const tamperedWireSite = await buildMockV3Site({
    includeRelease: true,
    releaseOverrides: {
      digest: "aa".repeat(32),
      servedBody: JSON.stringify(
        {
          v: 1,
          issuer: "did:web:example.test",
          files: { count: 1, digest: goodSite.assets.digest },
        },
        null,
        2
      ),
    },
  });
  // Align servedBody digest to tamperedWireSite's own assets digest so JSON would look valid if manifest match were ignored:
  const matchingTamperedBody = JSON.stringify({
    v: 1,
    issuer: "did:web:example.test",
    files: { count: 1, digest: tamperedWireSite.assets.digest },
  });
  const tamperedWireSite2 = await buildMockV3Site({
    includeRelease: true,
    releaseOverrides: {
      digest: "aa".repeat(32),
      servedBody: matchingTamperedBody,
    },
  });
  // Recompute with exact digest for tamperedWireSite2 (same index.html -> same assets digest):
  assert.equal(tamperedWireSite2.assets.digest, tamperedWireSite.assets.digest);
  const tamperedWireRes = await verifySite(tamperedWireSite2.origin, {
    skipRekor: true,
    fetchImpl: tamperedWireSite2.fetchImpl,
    knownSiteKeys: tamperedWireSite2.pinnedKeyset,
  });
  assert.equal(tamperedWireRes.ok, false);
  const tamperedWireRel = tamperedWireRes.checks.find((c) => c.name.includes("/release.json"));
  assert.equal(tamperedWireRel?.ok, false);
  assert.equal(tamperedWireRel?.detail, RELEASE_MISMATCH_ERROR);

  // 6. Malformed /release.json or wrong issuer fails with exact message.
  for (const overrides of [{ rawBody: "not json" }, { files: null }, { issuer: "did:web:other.test" }]) {
    const badDocSite = await buildMockV3Site({ includeRelease: true, releaseOverrides: overrides });
    const badDocRes = await verifySite(badDocSite.origin, {
      skipRekor: true,
      fetchImpl: badDocSite.fetchImpl,
      knownSiteKeys: badDocSite.pinnedKeyset,
    });
    assert.equal(badDocRes.ok, false);
    const badDocRel = badDocRes.checks.find((c) => c.name.includes("/release.json"));
    assert.equal(badDocRel?.ok, false);
    assert.equal(badDocRel?.detail, RELEASE_MISMATCH_ERROR);
  }

  // 7. End-to-end CLI check: mismatched /release.json prints exact message and exits 1; missing /release.json prints plain note and exits 0.
  const cliPath = resolve(dirname(fileURLToPath(import.meta.url)), "..", "bin", "candlefish-sounding.mjs");
  for (const scenario of ["mismatch", "missing"]) {
    const server = createServer();
    await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
    const { port } = server.address();
    const localOrigin = `http://127.0.0.1:${port}`;
    const localSite = await buildMockV3Site(
      scenario === "mismatch"
        ? { origin: localOrigin, includeRelease: true, releaseOverrides: { digest: "00".repeat(32) } }
        : { origin: localOrigin, includeRelease: false }
    );
    server.on("request", async (req, res) => {
      const chunks = [];
      for await (const ch of req) chunks.push(ch);
      const body = chunks.length ? Buffer.concat(chunks).toString("utf8") : undefined;
      const response = await localSite.fetchImpl(`${localOrigin}${req.url}`, { method: req.method, body });
      const headers = {};
      response.headers.forEach((v, k) => {
        headers[k] = v;
      });
      res.writeHead(response.status, headers);
      res.end(Buffer.from(await response.arrayBuffer()));
    });
    try {
      if (scenario === "mismatch") {
        let failed = null;
        try {
          await execFileAsync(process.execPath, [cliPath, "verify", localOrigin, "--skip-dns", "--skip-rekor"]);
        } catch (err) {
          failed = err;
        }
        assert.ok(failed, "CLI must exit non-zero on /release.json mismatch");
        assert.equal(failed.code, 1);
        assert.ok(
          failed.stdout.includes(`FAIL Offline release binding (/release.json matches /assets.json): ${RELEASE_MISMATCH_ERROR}`),
          `Unexpected stdout:\n${failed.stdout}`
        );
      } else {
        const { stdout } = await execFileAsync(process.execPath, [
          cliPath,
          "verify",
          localOrigin,
          "--skip-dns",
          "--skip-rekor",
        ]);
        assert.ok(stdout.includes(`note ${NO_RELEASE_DOCUMENT_NOTE}`), `Expected plain missing-release note:\n${stdout}`);
        assert.ok(
          stdout.includes(`note ${unknownSiteKeysNote("127.0.0.1")}`),
          `Expected plain unknown-host note:\n${stdout}`
        );
      }
    } finally {
      await new Promise((resolveClose) => server.close(resolveClose));
    }
  }
});

/** The stand-in site with some answers changed: { "/path": (body, times asked) => body, or a Response }, and tools by name. */
function changed(site, paths = {}, tools = {}) {
  const asked = {};
  return async (url, init) => {
    const res = await site.fetchImpl(url, init);
    const path = String(url).startsWith(site.origin) ? String(url).slice(site.origin.length) : String(url);
    if (path === "/mcp") {
      const name = JSON.parse(init.body).params.name;
      if (!tools[name]) return res;
      const answer = await res.json();
      asked[name] = (asked[name] || 0) + 1;
      answer.result.structuredContent = await tools[name](answer.result.structuredContent, asked[name]);
      return new Response(JSON.stringify(answer), { status: 200 });
    }
    if (!paths[path]) return res;
    const text = await res.text();
    const next = await paths[path](text);
    return next instanceof Response ? next : new Response(typeof next === "string" ? next : JSON.stringify(next), { status: 200, headers: res.headers });
  };
}

test("a document that is not JSON, lacks a field or never ends is one failed check that names it", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("this Node.js cannot verify ML-DSA-65");
  const site = await buildMockV3Site();
  const run = (paths) => verifySite(site.origin, { skipRekor: true, fetchImpl: changed(site, paths), knownSiteKeys: site.pinnedKeyset });
  const edit = (change) => (text) => { const doc = JSON.parse(text); change(doc); return doc; };
  assert.equal((await run({})).ok, true);
  for (const [path, change, said] of [
    ["/.well-known/jwks.json", () => "[]", "/.well-known/jwks.json is not a JSON object"],
    ["/.well-known/did.json", () => "<!doctype html>", `${site.origin}/.well-known/did.json is not JSON`],
    ["/manifest.json", edit((d) => { delete d.entries; }), '/manifest.json: "entries" is missing or malformed'],
    ["/manifest.json", edit((d) => { d.entries[0] = null; }), '/manifest.json: "entries" is missing or malformed'],
    ["/manifest.json", edit((d) => { d.entries[0].path = "//elsewhere.test/a"; }), '/manifest.json: "entries" is missing or malformed'],
    ["/manifest.json", edit((d) => { d.root = 7; }), '/manifest.json: "root" is missing or malformed'],
    ["/assets.json", edit((d) => { d.digest = "zz"; }), '/assets.json: "digest" is missing or malformed'],
    ["/assets.json", edit((d) => { d.entries[0].len = -1; }), '/assets.json: "entries" is missing or malformed'],
    ["/anchor.json", () => "{}", '/anchor.json: "manifest_anchor.envelope.payload" is missing or malformed'],
    ["/soundings.json", edit((d) => { d.size = "2"; }), '/soundings.json: "size" is missing or malformed'],
    ["/cryptography.json", edit((d) => { d.algorithms = null; }), '/cryptography.json: "algorithms" is missing or malformed'],
  ]) {
    const res = await run({ [path]: change });
    assert.equal(res.ok, false, path);
    assert.equal(res.checks.at(-1).ok, false, path);
    assert.equal(res.checks.at(-1).detail, said);
  }
  // The same for what the site's tools answer.
  for (const [tool, change, said] of [
    ["manifest_proof", (a) => ({ ...a, audit_path: ["zz"] }), 'the answer of manifest_proof: "audit_path" is missing or malformed'],
    ["soundings_head", (a) => ({ ...a, consistency: null }), 'the answer of soundings_head: "consistency.first_root" is missing or malformed'],
    ["soundings_proof", (a) => ({ ...a, entry: 1 }), 'the answer of soundings_proof: "entry" is missing or malformed'],
    ["presentation_challenge", (a) => ({ ...a, nonce: 7 }), 'the answer of presentation_challenge: "nonce" is missing or malformed'],
    ["sounding_test_vector", (a) => ({ ...a, submission: { ...a.submission, sig_hex: "x" } }), 'the answer of sounding_test_vector: "submission.sig_hex" is missing or malformed'],
  ]) {
    const res = await verifySite(site.origin, { skipRekor: true, fetchImpl: changed(site, {}, { [tool]: change }), knownSiteKeys: site.pinnedKeyset });
    assert.deepEqual([res.ok, res.checks.at(-1).detail], [false, said]);
  }
  // An answer without an end is given up on early, not read into memory.
  let pieces = 0;
  const endless = () => new Response(new ReadableStream({ pull(c) { pieces++; c.enqueue(new Uint8Array(1 << 20).fill(32)); } }), { status: 200 });
  const res = await run({ "/soundings.json": endless });
  assert.match(res.checks.at(-1).detail, /\/soundings\.json is longer than the \d+ bytes it may have/);
  assert.ok(pieces < 24, `${pieces} pieces of a megabyte`);
  pieces = 0;
  const dns = await verifySite(site.origin, {
    skipRekor: true,
    knownSiteKeys: site.pinnedKeyset,
    fetchImpl: (url, init) => (String(url).startsWith("https://dns.google/") ? endless() : site.fetchImpl(url, init)),
  });
  assert.match(dns.checks.find((c) => c.name.startsWith("DNSSEC validation")).detail, /Google: https:\/\/dns\.google\/resolve\?\S+ is longer than the 262144 bytes it may have/);
  assert.ok(pieces < 4, `${pieces} pieces of a megabyte`);
  // A page file that goes on after its listed length is not that file.
  const longer = await run({ "/index.html": (text) => `${text}<script>1</script>` });
  const pageFiles = longer.checks.find((c) => c.name.startsWith("Page asset statement"));
  assert.equal(pageFiles.ok, false);
  assert.match(pageFiles.detail, /^0\/1 assets .*\/index\.html is longer than the \d+ bytes it may have/, "and the check names it");
  const other = await run({ "/index.html": (text) => text.replace("example", "exAmple") });
  assert.match(other.checks.find((c) => c.name.startsWith("Page asset statement")).detail, /\. \/index\.html is not the file that is listed$/);
  // An answer of the tools' address that is no object at all.
  for (const [body, said] of [["null", "MCP tools/call: the answer is not a JSON object"], ['{"jsonrpc":"2.0","id":1}', "MCP tools/call: the answer has no result"]]) {
    const res = await verifySite(site.origin, {
      skipRekor: true,
      knownSiteKeys: site.pinnedKeyset,
      fetchImpl: (url, init) => (String(url).endsWith("/mcp") ? new Response(body, { status: 200 }) : site.fetchImpl(url, init)),
    });
    assert.deepEqual([res.ok, res.checks.at(-1).detail], [false, said]);
  }
});

const digestField = (bytes, alg = "sha256") => `:${createHash(alg).update(bytes).digest("base64")}:`;

test("fetch undoes gzip and hands on the headers as they were sent", async () => {
  const server = createServer((req, res) => {
    res.setHeader("Content-Encoding", "gzip");
    res.setHeader("Repr-Digest", `sha-256=${digestField(gzipSync("the bytes inside"))}`);
    // Two lines of one field: fetch joins them.
    res.setHeader("Unencoded-Digest", [`sha-512=${digestField("the bytes inside", "sha512")}`, `sha-256=${digestField("the bytes inside")}`]);
    res.end(gzipSync("the bytes inside"));
  });
  await new Promise((up) => server.listen(0, "127.0.0.1", up));
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/`);
    const bytes = new Uint8Array(await res.arrayBuffer());
    assert.deepEqual([Buffer.from(bytes).toString(), res.headers.get("content-encoding")], ["the bytes inside", "gzip"]);
    assert.match(res.headers.get("unencoded-digest"), /^sha-512=.*, *sha-256=/);
    assert.equal(digestFieldsAgree(res.headers, sha256(bytes)), true);
  } finally {
    await new Promise((closed) => server.close(closed));
  }
});

test("a digest field is read as the dictionary it is", () => {
  const abc = digestField("abc");
  const x = digestField("x");
  const right = [
    `sha-256=${abc}`,
    `sha-256=${abc.replace(/=+:$/, ":")}`, // without its padding
    `sha-512=${digestField("abc", "sha512")}, sha-256=${abc}`,
    `sha-512=${digestField("abc", "sha512").replace("==:", "=:")}, sha-256=${abc}`, // with half of it
    `sha-256=${abc},\tsha-512=${digestField("abc", "sha512")}`,
    `sha-256=${abc};note="a, b";q=0.5;x`,
    `sha-256=${abc};d=@0;t=%"caf%c3%a9, or not"; n=-999999999999999;dec=123456789012.125;tok=*a/b:c;b=?1;y=:YQ==:`,
    `other="sha-256=${x}", sha-256=${abc}`,
    `sha-256=${x}, sha-256=${abc}`,
  ];
  for (const field of right) assert.equal(bytesToHex(sha256OfDigestField(field) ?? []), sha256Hex("abc"), field);
  assert.equal(bytesToHex(sha256OfDigestField(`sha-256=${abc}, sha-256=${x}`)), sha256Hex("x"), "of two with one name, the last");
  for (const field of [
    "",
    "sha-256",
    `SHA-256=${abc}`,
    `sha-256=${abc},`,
    `,sha-256=${abc}`,
    `sha-256=${abc} sha-512=${abc}`,
    `sha-256=(${abc})`,
    `sha-256="${abc}"`,
    `sha-256=${abc.slice(1, -1)}`,
    `sha-256=${abc};dec=1234567890123.5`, // one digit too many
    `sha-256=${abc};t=%"%C3%A9"`, // capitals where the grammar has none
    `sha-256=${abc};t=%"%ff"`, // not UTF-8
    `sha-256=${abc};s="not a display string: %";t=%"%c3"`,
    `sha-256=${abc};y=:Y=Q:`, // padding in the middle
    `sha-256=${abc}, other=:YWJjZ:`, // five letters are no bytes
    `sha-256=${abc.slice(0, -3)}:`, // 42 letters are 31 bytes and a rest, which is another digest
    `sha-256=${abc};n="open`,
    `sha-256=${abc},\u00a0other=?1`, // a space that is not ASCII
    `\u00a0sha-256=${abc}`,
    `sha-256=${abc};s="\u00e9"`,
    `sha-512=${digestField("abc", "sha512")}`,
  ]) assert.notEqual(bytesToHex(sha256OfDigestField(field) ?? []), sha256Hex("abc"), field);
  assert.notEqual(sha256OfDigestField(`sha-256=${abc};s="%";t=%"%c3%a9"`), null, "a percent sign in a string is only a letter");
  // Long fields that are wrong at their very end are still read quickly.
  for (const long of [';a="b"'.repeat(20_000), `;a=${"b".repeat(100_000)}`, `;a="${"b".repeat(100_000)}"`, `;${"a".repeat(100_000)}`, `;a=:${"YWJj".repeat(25_000)}:`, `;a=%"${"%61".repeat(30_000)}"`, ", a=1".repeat(20_000)]) {
    const start = performance.now();
    assert.equal(sha256OfDigestField(`sha-256=${abc}${long}\u0001`), null);
    assert.ok(performance.now() - start < 1000, long.slice(0, 8));
  }
});

test("what an answer says of its bytes is compared with the bytes fetch gives", async (t) => {
  const text = "the bytes inside";
  const inside = `sha-256=${digestField(text)}`;
  const onTheWire = `sha-256=${digestField(gzipSync(text))}`;
  const cases = [
    ["gzipped, with both", { "Content-Encoding": "gzip", "Repr-Digest": onTheWire, "Unencoded-Digest": inside }, true],
    ["another coding, with both", { "content-encoding": "br", "REPR-DIGEST": onTheWire, "unencoded-digest": inside }, true],
    ["two codings", { "Content-Encoding": "deflate, gzip", "Repr-Digest": onTheWire, "Unencoded-Digest": inside }, true],
    ["plain, with both", { "Repr-Digest": inside, "Unencoded-Digest": inside }, true],
    ["plain, with a SHA-512 beside it", { "Repr-Digest": `sha-512=${digestField(text, "sha512")}, ${inside}` }, true],
    ["plain, with Repr-Digest alone", { "Repr-Digest": inside }, true],
    ["plain, with Unencoded-Digest alone", { "Unencoded-Digest": inside }, true],
    ["an empty Content-Encoding is none", { "Content-Encoding": "", "Repr-Digest": inside }, true],
    ["identity is none", { "Content-Encoding": "identity", "Repr-Digest": inside }, true],
    ["gzipped, and only the gzipped bytes named", { "Content-Encoding": "gzip", "Repr-Digest": onTheWire }, false],
    ["gzipped, and Repr-Digest given for the bytes inside", { "Content-Encoding": "GZIP", "Repr-Digest": inside }, false],
    ["gzipped, and the two exchanged", { "Content-Encoding": "gzip", "Repr-Digest": inside, "Unencoded-Digest": onTheWire }, false],
    ["plain, and Repr-Digest is another", { "Repr-Digest": onTheWire, "Unencoded-Digest": inside }, false],
    ["plain, and Unencoded-Digest is another", { "Repr-Digest": inside, "Unencoded-Digest": onTheWire }, false],
    ["plain, and one of them is empty", { "Repr-Digest": inside, "Unencoded-Digest": "" }, false],
    ["plain, and only a SHA-512", { "Repr-Digest": `sha-512=${digestField(text, "sha512")}` }, false],
    ["neither", {}, false],
  ];
  for (const [said, headers, ok] of cases) assert.equal(digestFieldsAgree(new Headers(headers), sha256(utf8Bytes(text))), ok, said);

  // And the site as a whole passes or fails by it.
  if (!isNativeMlDsa65Supported()) return t.skip("this Node.js cannot verify ML-DSA-65");
  const site = await buildMockV3Site();
  for (const [headersOf, ok] of [
    [(doc) => ({ "Content-Encoding": "gzip", "Repr-Digest": `sha-256=${digestField(gzipSync(doc))}`, "Unencoded-Digest": `sha-256=${digestField(doc)}` }), true],
    [(doc) => ({ "Content-Encoding": "gzip", "Repr-Digest": `sha-256=${digestField(gzipSync(doc))}` }), false],
  ]) {
    const res = await verifySite(site.origin, {
      skipRekor: true,
      knownSiteKeys: site.pinnedKeyset,
      fetchImpl: changed(site, {
        "/facts.json": (doc) =>
          new Response(doc, {
            status: 200,
            headers: { "Content-Type": "application/json; charset=utf-8", ETag: `W/"${createHash("sha256").update(doc).digest("hex")}"`, ...headersOf(doc) },
          }),
      }),
    });
    assert.equal(res.checks.find((c) => c.name.startsWith("All manifest documents match")).ok, ok);
    assert.equal(res.ok, ok);
  }
});

test("every earlier head says when it was signed, and none is out of order", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("this Node.js cannot verify ML-DSA-65");
  const at = (iat) => (now) => ({ iat: typeof iat === "number" ? now + iat : iat });
  const run = async (earlierHeads, more = {}) => {
    const site = await buildMockV3Site({ earlierHeads, ...more });
    const res = await verifySite(site.origin, { skipRekor: true, fetchImpl: site.fetchImpl, knownSiteKeys: site.pinnedKeyset });
    return res.checks.find((c) => c.name === "Manifest STH history chain");
  };
  for (const [heads, ok, said] of [
    [[at(-20), at(-10), at(-10)], true, "3 prior heads"],
    [[at(-10), at(-20)], false, "earlier head 2 is out of order"],
    [[at(-10), at(5)], false, "earlier head 2 is out of order"],
    [[at(-10), at(undefined)], false, "earlier head 2 has no proper time of signing"],
    [[at(null)], false, "earlier head 1 has no proper time of signing"],
    [[at("1798000000")], false, "earlier head 1 has no proper time of signing"],
    [[(now) => ({ iat: now - 10, iss: "did:web:elsewhere.test" })], false, "earlier head 1 is another site's"],
  ]) {
    const { ok: got, detail } = await run(heads);
    assert.deepEqual([got, detail], [ok, said]);
  }
  for (const time of [undefined, null, "1798000000", -1]) {
    const { ok, detail } = await run([], { headTime: () => time });
    assert.deepEqual([ok, detail], [false, "the present head has no proper time of signing"]);
  }
});

test("the fresh nonce is checked whole: issuer, purpose, site, length, MAC and lifetime", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("this Node.js cannot verify ML-DSA-65");
  const site = await buildMockV3Site();
  const now = Math.floor(Date.now() / 1000);
  t.mock.timers.enable({ apis: ["Date"], now: now * 1000 });
  const signed = async (claims) => {
    const input = `${makeProtectedHeaderB64u("cf-nonce+jwt", site.ed.challenge.kid)}.${b64urlEncode(utf8Bytes(canonicalJson(claims)))}`;
    return `${input}.${b64urlEncode(new Uint8Array(await crypto.subtle.sign("Ed25519", site.ed.challenge.kp.privateKey, utf8Bytes(input))))}`;
  };
  const run = async (claims, answer = {}) => {
    const n = b64urlEncode(new Uint8Array(16).fill(3));
    const all = { v: 1, iss: `did:web:${site.host}`, aud: `${site.origin}/mcp#descent_begin`, iat: now, exp: now + 120, n, mac: b64urlEncode(new Uint8Array(32)), ...claims };
    const token = await signed(all);
    const res = await verifySite(site.origin, {
      skipRekor: true,
      knownSiteKeys: site.pinnedKeyset,
      fetchImpl: changed(site, {}, { presentation_challenge: (a) => ({ ...a, nonce: all.n, challenge_token: token, ...answer }) }),
    });
    const check = res.checks.find((c) => c.name.startsWith("presentation_challenge"));
    assert.equal(res.ok, check.ok, "nothing else is touched");
    return [check.ok, check.detail];
  };
  assert.deepEqual(await run({}), [true, "purpose=descent_begin ttl=120s"]);
  // A clock may be five minutes off, either way, and not a second more.
  assert.deepEqual(await run({ iat: now - 420, exp: now - 300 }), [true, "purpose=descent_begin ttl=120s"]);
  assert.deepEqual(await run({ iat: now + 300, exp: now + 420 }), [true, "purpose=descent_begin ttl=120s"]);
  for (const [claims, answer, said] of [
    [{ iss: "did:web:elsewhere.test" }, {}, "it names another issuer"],
    [{ aud: "https://elsewhere.test/mcp#descent_begin" }, {}, "it is for another purpose or another site"],
    [{}, { purpose: "sounding_introduce" }, "it is for another purpose or another site"],
    [{ n: b64urlEncode(new Uint8Array(15)) }, {}, "its nonce is not 16 bytes, or not the one it came with"],
    [{}, { nonce: b64urlEncode(new Uint8Array(16)) }, "its nonce is not 16 bytes, or not the one it came with"],
    [{ mac: b64urlEncode(new Uint8Array(31)) }, {}, "its MAC is not 32 bytes"],
    [{ exp: now + 7200 }, {}, "it has no proper lifetime"],
    [{ exp: now }, {}, "it has no proper lifetime"],
    [{ iat: now - 4000, exp: now - 3880 }, {}, "it is not of now (or this machine's clock is more than five minutes off)"],
    [{ iat: now - 421, exp: now - 301 }, {}, "it is not of now (or this machine's clock is more than five minutes off)"],
    [{ iat: now + 301, exp: now + 421 }, {}, "it is not of now (or this machine's clock is more than five minutes off)"],
    [{}, { ok: false, error: "signing_unavailable" }, "signing_unavailable"],
    [{}, { challenge_token: "a.b.c" }, "its signature is not by the challenge key"],
  ]) assert.deepEqual(await run(claims, answer), [false, said]);
});

test("the log's head that proofs are asked of has to be the one that is signed, and a log that grows meanwhile is asked again", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("this Node.js cannot verify ML-DSA-65");
  const site = await buildMockV3Site();
  const run = async (tools, paths = {}) => {
    const res = await verifySite(site.origin, { skipRekor: true, fetchImpl: changed(site, paths, tools), knownSiteKeys: site.pinnedKeyset });
    return res.checks.find((c) => c.name.startsWith("Public Sounding log")).ok;
  };
  assert.equal(await run({ soundings_head: (head) => ({ ...head, root: "ab".repeat(32) }) }), false, "another head of the same size");
  assert.equal(await run({ soundings_head: (head) => ({ ...head, size: head.size + 1 }) }), false, "it never agrees with what is signed");
  assert.equal(await run({ soundings_proof: (proof) => ({ ...proof, index: 0 }) }), false, "a proof of another entry");
  // The signed log is the one of a moment ago, with one entry less than its head has by now. Asked again, it has caught up.
  const earlier = await site.logAt(1);
  let times = 0;
  assert.equal(await run({}, { "/soundings.json": (text) => (++times === 1 ? earlier : text) }), true, "it grew once");
  assert.equal(times, 2, "and was read again once");
  assert.equal(await run({}, { "/soundings.json": () => earlier }), false, "it stays behind its own head");
});

test("Rekor is asked for both anchors: the manifest's has to be there, and a log head that is not there yet is a note", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("this Node.js cannot verify ML-DSA-65");
  const site = await buildMockV3Site();
  const hashes = [];
  const fetchImpl = async (url, init) => {
    if (!String(url).startsWith("https://rekor.sigstore.dev/")) return site.fetchImpl(url, init);
    hashes.push(JSON.parse(init.body).hash);
    return new Response("[]", { status: 200 });
  };
  const res = await verifySite(site.origin, { fetchImpl, knownSiteKeys: site.pinnedKeyset });
  assert.equal(new Set(hashes).size, 2);
  assert.deepEqual(res.checks.filter((c) => !c.ok).map((c) => c.detail), [NO_REKOR_ENTRY_ERROR]);
  assert.deepEqual(res.notes, [LOG_HEAD_NOT_AT_REKOR_NOTE]);

  // With an entry for each, both are checked to the end. An entry that is not of the envelope fails, and so does an answer of another form.
  const rekor = standInRekor();
  const { manifest_anchor: ofManifest, sounding_log_anchor: ofLog } = site.anchor;
  const good = (block) => rekor.entryFor(block.envelope_sha256, block.payload_sha256, block.verifier_pem_b64);
  const faults = async (forLog, found = ["an-entry"]) => {
    const answers = { [`sha256:${ofManifest.envelope_sha256}`]: ["of-manifest"], [`sha256:${ofLog.envelope_sha256}`]: found };
    const entries = { "of-manifest": good(ofManifest), "an-entry": forLog };
    const run = await verifySite(site.origin, {
      knownSiteKeys: site.pinnedKeyset,
      rekorPublicKeyPem: rekor.pem,
      fetchImpl: async (url, init) => {
        if (!String(url).startsWith("https://rekor.sigstore.dev/")) return site.fetchImpl(url, init);
        const id = String(url).split("/").at(-1);
        return new Response(JSON.stringify(init.body ? answers[JSON.parse(init.body).hash] : { [id]: entries[id] }), { status: 200 });
      },
    });
    assert.deepEqual(run.notes, []);
    assert.equal(run.checks.find((c) => c.name.startsWith("Sigstore Rekor manifest"))?.ok, true);
    const log = run.checks.find((c) => c.name.startsWith("Sigstore Rekor sounding log"));
    assert.equal(run.ok, log.ok);
    return log.ok ? "" : log.detail;
  };
  assert.equal(await faults(good(ofLog)), "");
  assert.match(await faults(good(ofManifest)), /do not match expected DSSE envelope/);
  assert.match(await faults({ ...good(ofLog), integratedTime: 1796360001 }), /SET signature verification failed/);
  assert.match(await faults(good(ofLog), { hits: 1 }), /Rekor's answer is not a list of entries/);
});

test("built-in 10 key IDs for candlefish.ai reject live key swaps (even with matching DNS) and note unknown hosts", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("this Node.js cannot verify ML-DSA-65");

  // 1. Sanity-check the 10 built-in key IDs carried for candlefish.ai.
  const cf = KNOWN_SITE_KEYS["candlefish.ai"];
  assert.ok(cf);
  assert.equal(cf.slh_dsa_sha2_128s?.manifest, "llCTq87vniZiZICnyvMg-EbK-M3bVb-LXNKpe5eiUuY");
  const allKids = [...Object.values(cf.ed25519), ...Object.values(cf.ml_dsa_65), ...Object.values(cf.slh_dsa_sha2_128s)];
  assert.equal(allKids.length, 10);
  assert.equal(new Set(allKids).size, 10);
  for (const kid of allKids) assert.match(kid, /^[A-Za-z0-9_-]{43}$/);
  // The spare key is known too, and is none of the ten.
  assert.match(cf.ml_dsa_65_standby, /^[A-Za-z0-9_-]{43}$/);
  assert.ok(!allKids.includes(cf.ml_dsa_65_standby));

  // 2. Full Cloudflare account takeover simulation on https://candlefish.ai:
  //    fresh attacker keys across JWKS, DID, facts, both DNSSEC DoH resolvers, manifest, release, assets, anchor, and log.
  for (const variantOrigin of ["https://candlefish.ai", "https://CANDLEFISH.AI", "https://candlefish.ai."]) {
    const takeover = await buildMockV3Site({ origin: variantOrigin, includeRelease: true });
    const res = await verifySite(variantOrigin, { skipRekor: true, fetchImpl: takeover.fetchImpl });
    assert.equal(res.ok, false, `${variantOrigin} must fail when live keys differ from built-in pins`);
    const pinCheck = res.checks.find((c) => c.name.includes("Pinned keys built into this tool for candlefish.ai (10 key IDs)"));
    assert.equal(pinCheck?.ok, false);
    assert.equal(pinCheck?.detail, UNKNOWN_KEYS_ERROR);
    // Every other check passed (proving DNS + site agreement alone would have been fooled without built-in pins):
    const otherFailures = res.checks.filter((c) => !c.ok && c !== pinCheck);
    assert.deepEqual(otherFailures, [], `Only pinned keys check should fail for ${variantOrigin}`);

    // Must still fail even with --skip-dns:
    const skipDnsRes = await verifySite(variantOrigin, { skipDns: true, skipRekor: true, fetchImpl: takeover.fetchImpl });
    assert.equal(skipDnsRes.ok, false);
    assert.equal(
      skipDnsRes.checks.find((c) => c.name.includes("Pinned keys built into this tool"))?.detail,
      UNKNOWN_KEYS_ERROR
    );
  }

  // 3. Changing any single one of the 9 key IDs (5 Ed25519 or 4 ML-DSA-65) fails with UNKNOWN_KEYS_ERROR.
  const site = await buildMockV3Site({ origin: "https://example.test", includeRelease: true });
  const parsed = resolveSiteKeyset(site.jwks, site.facts);
  const passAll = checkPinnedSiteKeys("example.test", {
    v3: parsed.v3,
    jwks: site.jwks,
    edByRole: parsed.edByRole,
    pqByRole: parsed.pqByRole,
    knownSiteKeys: site.pinnedKeyset,
  });
  assert.equal(passAll.known, true);
  assert.equal(passAll.ok, true);

  for (const role of ["manifest", "online", "log", "assets", "challenge"]) {
    const mutatedPins = {
      "example.test": {
        ed25519: { ...site.pinnedKeyset["example.test"].ed25519, [role]: "X".repeat(43) },
        ml_dsa_65: { ...site.pinnedKeyset["example.test"].ml_dsa_65 },
      },
    };
    const r = checkPinnedSiteKeys("example.test", {
      v3: parsed.v3,
      jwks: site.jwks,
      edByRole: parsed.edByRole,
      pqByRole: parsed.pqByRole,
      knownSiteKeys: mutatedPins,
    });
    assert.equal(r.ok, false, `changing Ed25519 ${role} must fail`);
    assert.equal(r.detail, UNKNOWN_KEYS_ERROR);
  }
  for (const role of ["manifest", "online", "log", "assets"]) {
    const mutatedPins = {
      "example.test": {
        ed25519: { ...site.pinnedKeyset["example.test"].ed25519 },
        ml_dsa_65: { ...site.pinnedKeyset["example.test"].ml_dsa_65, [role]: "Y".repeat(43) },
      },
    };
    const r = checkPinnedSiteKeys("example.test", {
      v3: parsed.v3,
      jwks: site.jwks,
      edByRole: parsed.edByRole,
      pqByRole: parsed.pqByRole,
      knownSiteKeys: mutatedPins,
    });
    assert.equal(r.ok, false, `changing ML-DSA-65 ${role} must fail`);
    assert.equal(r.detail, UNKNOWN_KEYS_ERROR);
  }

  // 4. Swapping two roles, adding an extra key to jwks.keys, or downgrading from cf-sig-v3 all fail.
  const swappedEd = { ...parsed.edByRole, manifest: parsed.edByRole.online, online: parsed.edByRole.manifest };
  assert.equal(
    checkPinnedSiteKeys("example.test", {
      v3: parsed.v3,
      jwks: site.jwks,
      edByRole: swappedEd,
      pqByRole: parsed.pqByRole,
      knownSiteKeys: site.pinnedKeyset,
    }).detail,
    UNKNOWN_KEYS_ERROR
  );
  assert.equal(
    checkPinnedSiteKeys("example.test", {
      v3: parsed.v3,
      jwks: { ...site.jwks, keys: [...site.jwks.keys, site.jwks.keys[0]] },
      edByRole: parsed.edByRole,
      pqByRole: parsed.pqByRole,
      knownSiteKeys: site.pinnedKeyset,
    }).detail,
    UNKNOWN_KEYS_ERROR
  );
  assert.equal(
    checkPinnedSiteKeys("example.test", {
      v3: false,
      jwks: site.jwks,
      edByRole: parsed.edByRole,
      pqByRole: parsed.pqByRole,
      knownSiteKeys: site.pinnedKeyset,
    }).detail,
    UNKNOWN_KEYS_ERROR
  );

  // 5. Any other site (not in KNOWN_SITE_KEYS) notes that it knows no keys for it and goes on as today.
  const otherRes = await verifySite(site.origin, { skipRekor: true, fetchImpl: site.fetchImpl });
  assert.equal(otherRes.ok, true, JSON.stringify(otherRes.checks.filter((c) => !c.ok), null, 2));
  assert.deepEqual(otherRes.notes, [unknownSiteKeysNote("example.test")]);
  assert.equal(
    otherRes.checks.some((c) => c.name.includes("Pinned keys built into this tool")),
    false
  );
});

test("pinned SLH-DSA-SHA2-128s manifest key passes on match and rejects swapped, stripped, or malformed keys even when origin and DNS agree", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("this Node.js cannot verify ML-DSA-65");
  if (!nativeSlhTestKeys()) return t.skip("this Node.js lacks SLH-DSA key generation or JWK export/import");

  // 1. Full 10-key takeover on https://candlefish.ai (attacker SLH key in JWKS, facts, manifest, and DNS v=cf3-slh).
  const tenKeyTakeover = await buildMockV3Site({
    origin: "https://candlefish.ai",
    includeRelease: true,
    includeThirdSignature: true,
    includeThirdKeyInPayload: true,
    includeSlhKeysInJwks: true,
    includeSlhKeyInFacts: true,
    includeCf3SlhDns: true,
  });
  for (const skipDns of [false, true]) {
    const res = await verifySite("https://candlefish.ai", { skipDns, skipRekor: true, fetchImpl: tenKeyTakeover.fetchImpl });
    assert.equal(res.ok, false);
    const pinCheck = res.checks.find((c) => c.name === "Pinned keys built into this tool for candlefish.ai (10 key IDs)");
    assert.equal(pinCheck?.ok, false);
    assert.equal(pinCheck?.detail, UNKNOWN_KEYS_ERROR);
    assert.deepEqual(res.checks.filter((c) => !c.ok && c !== pinCheck), []);
  }

  // 2. Pinned 10-key match passes end-to-end on a three-signature host.
  const slhSite = await buildMockV3Site({
    origin: "https://example.test",
    includeRelease: true,
    includeThirdSignature: true,
    includeThirdKeyInPayload: true,
    includeSlhKeysInJwks: true,
    includeSlhKeyInFacts: true,
    includeCf3SlhDns: true,
  });
  const slhPass = await verifySite(slhSite.origin, {
    skipRekor: true,
    fetchImpl: slhSite.fetchImpl,
    knownSiteKeys: slhSite.pinnedKeyset,
  });
  assert.equal(slhPass.ok, true, JSON.stringify(slhPass.checks.filter((c) => !c.ok), null, 2));
  const slhPassPin = slhPass.checks.find((c) => c.name === "Pinned keys built into this tool for example.test (10 key IDs)");
  assert.equal(slhPassPin?.ok, true);
  assert.equal(slhPassPin?.detail, "all 10 live key IDs match (5 Ed25519 + 4 ML-DSA-65 + 1 SLH-DSA-SHA2-128s)");

  // 3. Swapping ONLY the SLH manifest key while altering both origin JWKS and DNS TXT together fails the built-in pin check.
  const wrongSlhPins = {
    "example.test": {
      ...slhSite.pinnedKeyset["example.test"],
      slh_dsa_sha2_128s: { manifest: "Z".repeat(43) },
    },
  };
  for (const skipDns of [false, true]) {
    const slhSwapRes = await verifySite(slhSite.origin, {
      skipDns,
      skipRekor: true,
      fetchImpl: slhSite.fetchImpl,
      knownSiteKeys: wrongSlhPins,
    });
    assert.equal(slhSwapRes.ok, false);
    const slhSwapPin = slhSwapRes.checks.find((c) => c.name === "Pinned keys built into this tool for example.test (10 key IDs)");
    assert.equal(slhSwapPin?.ok, false);
    assert.equal(slhSwapPin?.detail, UNKNOWN_KEYS_ERROR);
    assert.deepEqual(
      slhSwapRes.checks.filter((c) => !c.ok && c !== slhSwapPin),
      [],
      "all non-pin checks pass when origin and DNS agree on the swapped SLH key, so the built-in pin catches it"
    );
  }

  // 4. Stripping slh_keys, adding an extra SLH key, or serving a malformed SLH JWK with matching kid all fail pinned keys.
  const slhParsed = resolveSiteKeyset(slhSite.jwks, slhSite.facts);
  for (const badJwks of [
    { ...slhSite.jwks, slh_keys: undefined },
    { ...slhSite.jwks, slh_keys: [] },
    { ...slhSite.jwks, slh_keys: [slhSite.jwks.slh_keys[0], slhSite.jwks.slh_keys[0]] },
    { ...slhSite.jwks, slh_keys: [{ ...slhSite.jwks.slh_keys[0], pub: b64urlEncode(Buffer.alloc(32, 9)) }] },
  ]) {
    assert.equal(
      checkPinnedSiteKeys("example.test", {
        v3: slhParsed.v3,
        jwks: badJwks,
        edByRole: slhParsed.edByRole,
        pqByRole: slhParsed.pqByRole,
        knownSiteKeys: slhSite.pinnedKeyset,
      }).detail,
      UNKNOWN_KEYS_ERROR
    );
  }

  // 5. Legacy 9-key knownSiteKeys without slh_dsa_sha2_128s remains backward compatible.
  const legacyNinePins = {
    "example.test": {
      ed25519: slhSite.pinnedKeyset["example.test"].ed25519,
      ml_dsa_65: slhSite.pinnedKeyset["example.test"].ml_dsa_65,
    },
  };
  const legacyRes = checkPinnedSiteKeys("example.test", {
    v3: slhParsed.v3,
    jwks: slhSite.jwks,
    edByRole: slhParsed.edByRole,
    pqByRole: slhParsed.pqByRole,
    knownSiteKeys: legacyNinePins,
  });
  assert.equal(legacyRes.ok, true);
  assert.equal(legacyRes.keyCount, 9);
  assert.equal(legacyRes.detail, "all 9 live key IDs match (5 Ed25519 + 4 ML-DSA-65)");
});

test("CLI check-cert verifies valid cf-sig-v3 certificate pair and rejects missing --pq", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("this Node.js cannot verify ML-DSA-65");
  const cliPath = resolve(dirname(fileURLToPath(import.meta.url)), "..", "bin", "candlefish-sounding.mjs");
  const server = createServer();
  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const { port } = server.address();
  const localOrigin = `http://127.0.0.1:${port}`;
  const localSite = await buildMockV3Site({ origin: localOrigin, includeRelease: true });

  const solverKp = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const solverRaw = new Uint8Array(await crypto.subtle.exportKey("raw", solverKp.publicKey));
  const solverX = b64urlEncode(solverRaw);
  const solverJkt = ed25519JwkThumbprintFromRaw(solverRaw);
  const now = Math.floor(Date.now() / 1000);
  const certClaims = {
    v: 1,
    iss: `did:web:127.0.0.1`,
    iat: now,
    exp: now + 3600,
    jti: "cert-test-1",
    cnf: { jkt: solverJkt, jwk: { kty: "OKP", crv: "Ed25519", x: solverX } },
    sig: { policy: SIG_POLICY_V3, kids: [localSite.ed.online.kid, localSite.pq.online.kid] },
  };
  const payloadB64 = b64urlEncode(utf8Bytes(canonicalJson(certClaims)));
  const edHdr = makeProtectedHeaderB64u("cf-sounding+jwt", localSite.ed.online.kid);
  const edSig = new Uint8Array(
    await crypto.subtle.sign("Ed25519", localSite.ed.online.kp.privateKey, utf8Bytes(`${edHdr}.${payloadB64}`))
  );
  const cert = `${edHdr}.${payloadB64}.${b64urlEncode(edSig)}`;
  const pqHdr = makePqProtectedHeaderB64u("cf-sounding+jwt", localSite.pq.online.kid);
  const pqSig = nodeSign(null, Buffer.from(`${pqHdr}.${payloadB64}`, "utf8"), localSite.pq.online.kp.privateKey);
  const certPq = `${pqHdr}.${payloadB64}.${b64urlEncode(pqSig)}`;

  server.on("request", async (req, res) => {
    const response = await localSite.fetchImpl(`${localOrigin}${req.url}`, { method: req.method });
    const headers = {};
    response.headers.forEach((v, k) => {
      headers[k] = v;
    });
    res.writeHead(response.status, headers);
    res.end(Buffer.from(await response.arrayBuffer()));
  });
  try {
    const { stdout } = await execFileAsync(process.execPath, [
      cliPath,
      "check-cert",
      cert,
      "--pq",
      certPq,
      localOrigin,
    ]);
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.valid, true);
    assert.equal(parsed.policy, SIG_POLICY_V3);
    assert.equal(parsed.pqVerifiedMath, true);
    assert.equal(parsed.claims.jti, "cert-test-1");

    let missingPqErr = null;
    try {
      await execFileAsync(process.execPath, [cliPath, "check-cert", cert, localOrigin]);
    } catch (err) {
      missingPqErr = err;
    }
    assert.ok(missingPqErr);
    assert.equal(missingPqErr.code, 1);
    assert.match(missingPqErr.stderr, /second_signature_required/);
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
  }
});
