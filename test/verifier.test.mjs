import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  b64Encode,
  b64urlEncode,
  bytesToHex,
  canonicalJson,
  dssePae,
  ed25519JwkThumbprintFromRaw,
  hexToBytes,
  importEd25519PublicJwk,
  isNativeMlDsa65Supported,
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
import { parseDnsPin, parseDnsPins, verifySite } from "../lib/verify.mjs";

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
  const pin = parseDnsPin([["v=cf1; manifest=" + "A".repeat(43) + "; online=" + "B".repeat(43)]]);
  assert.deepEqual(pin, {
    manifest: "A".repeat(43),
    online: "B".repeat(43),
    raw: "v=cf1; manifest=" + "A".repeat(43) + "; online=" + "B".repeat(43),
  });
  assert.equal(parseDnsPin([["v=spf1 include:_spf.google.com ~all"]]), null);
  assert.equal(ed25519JwkThumbprintFromRaw(new Uint8Array(32)).length, 43);

  const n1 = soundingIntroduceNonce({ agent_name: "A", contact: "B", message: "C" });
  const n2 = soundingIntroduceNonce({ message: "C", contact: "B", agent_name: "A" });
  const n3 = soundingIntroduceNonce({ agent_name: "A", contact: "B", message: "D" });
  assert.equal(n1, n2);
  assert.notEqual(n1, n3);
});

test("Rekor entry cryptographic verification accepts valid proof and rejects tampered proof", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const digest = createHash("sha256").update(spkiDer).digest();
  const logID = digest.toString("hex");
  const keyHint = digest.subarray(0, 4);

  const envSha = "11".repeat(32);
  const paySha = "22".repeat(32);
  const verifierPemB64 = Buffer.from("-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n").toString("base64");
  const bodyBytes = utf8Bytes(
    JSON.stringify({
      apiVersion: "0.0.1",
      kind: "dsse",
      spec: {
        envelopeHash: { algorithm: "sha256", value: envSha },
        payloadHash: { algorithm: "sha256", value: paySha },
        signatures: [{ signature: "AA==", verifier: verifierPemB64 }],
      },
    })
  );
  const bodyB64 = b64Encode(bodyBytes);
  const leafHash = merkleLeafHash(bodyBytes);
  const sibling = merkleLeafHash(utf8Bytes("neighbor"));
  const rootBytes = merkleNodeHash(sibling, leafHash);
  const rootHex = bytesToHex(rootBytes);
  const noteBody = `rekor.sigstore.dev - 999999\n2\n${b64Encode(rootBytes)}`;
  const cpSig = nodeSign("sha256", utf8Bytes(`${noteBody}\n`), privateKey);
  const checkpoint = `${noteBody}\n\n— rekor.sigstore.dev ${Buffer.concat([keyHint, cpSig]).toString("base64")}\n`;
  const setSig = nodeSign(
    "sha256",
    utf8Bytes(canonicalJson({ body: bodyB64, integratedTime: 1796360000, logID, logIndex: 1 })),
    privateKey
  );

  const entry = {
    body: bodyB64,
    integratedTime: 1796360000,
    logID,
    logIndex: 1,
    verification: {
      signedEntryTimestamp: setSig.toString("base64"),
      inclusionProof: {
        checkpoint,
        hashes: [bytesToHex(sibling)],
        logIndex: 1,
        rootHash: rootHex,
        treeSize: 2,
      },
    },
  };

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
  await assert.rejects(
    async () => {
      const res = await verifySite(origin, { skipDns: true, skipRekor: true, fetchImpl: mockFetch });
      const didCheck = res.checks.find((c) => c.name.includes("DID document agrees"));
      assert.equal(didCheck?.ok, false);
    },
    /HTTP 404/
  );
  // Check the DID rejection directly by stopping before /manifest.json via throwing after first 3 calls or inspecting checks:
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
  const k = (ch) => ch.repeat(43);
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

test("Zero-dependency FIPS-204 ML-DSA-65 hybrid JWS and DSSE PAE companion verification", async () => {
  if (!isNativeMlDsa65Supported()) return;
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
});
