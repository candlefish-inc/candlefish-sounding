import assert from "node:assert/strict";
import { createPrivateKey, generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import {
  b64urlEncode,
  canonicalJson,
  ed25519JwkThumbprintFromRaw,
  HANDOVER_RECOVER_TYP,
  HANDOVER_ROTATE_TYP,
  importEd25519PublicJwk,
  isNativeMlDsa65Supported,
  isNativeSlh128sSupported,
  makePqProtectedHeaderB64u,
  makeProtectedHeaderB64u,
  PQ_ALG,
  pqJwkThumbprintFromRaw,
  sha256,
  sha256Hex,
  SLH_ALG,
  slhJwkThumbprintFromRaw,
  utf8Bytes,
  validateJwksHandoverKeys,
  verifyManifestHandover,
} from "../lib/crypto.mjs";
import { checkPinnedSiteKeys, parseDnsPins, resolveDnssecPins } from "../lib/verify.mjs";
import { nativeSlhTestKeys } from "./fixtures/native-slh.mjs";

function genEd() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwkPub = publicKey.export({ format: "jwk" });
  const raw = Buffer.from(jwkPub.x, "base64url");
  const kid = ed25519JwkThumbprintFromRaw(raw);
  return { privateKey, publicKey, raw, kid, jwk: { kty: "OKP", crv: "Ed25519", x: jwkPub.x, kid, alg: "Ed25519", use: "sig" } };
}

function genPq() {
  const { publicKey, privateKey } = generateKeyPairSync("ml-dsa-65");
  const spki = publicKey.export({ type: "spki", format: "der" });
  const raw = new Uint8Array(spki.subarray(spki.length - 1952));
  const pub = b64urlEncode(raw);
  const kid = pqJwkThumbprintFromRaw(raw);
  return { privateKey, publicKey, raw, kid, jwk: { kty: "AKP", alg: PQ_ALG, pub, kid, use: "sig" } };
}

function signJws(privateKey, headerB64u, payloadObj) {
  const p = b64urlEncode(utf8Bytes(canonicalJson(payloadObj)));
  const sig = sign(null, Buffer.from(`${headerB64u}.${p}`, "ascii"), privateKey);
  return `${headerB64u}.${p}.${b64urlEncode(sig)}`;
}

test("parseDnsPins accepts optional v=cf3-standby and v=cf3-next while rejecting unknown versions", () => {
  const k = (n) => b64urlEncode(sha256(utf8Bytes(`k-${n}`)));
  const valid = parseDnsPins([
    `v=cf1; manifest=${k(1)}; online=${k(2)}`,
    `v=cf2-pq; manifest_pq=${k(3)}; online_pq=${k(4)}; log_pq=${k(5)}; assets_pq=${k(6)}`,
    `v=cf2-roles; log=${k(7)}; assets=${k(8)}; challenge=${k(9)}`,
    `v=cf3-slh; manifest_slh=${k(10)}`,
    `v=cf3-standby; manifest_pq_standby=${k(11)}`,
    `v=cf3-next; manifest_pq_next=${k(12)}`,
  ]);
  assert.deepEqual(valid.malformed, []);
  assert.deepEqual(valid.duplicates, []);
  assert.equal(valid.cf3Standby.manifest_pq_standby, k(11));
  assert.equal(valid.cf3Next.manifest_pq_next, k(12));

  const dup = parseDnsPins([
    `v=cf3-standby; manifest_pq_standby=${k(11)}`,
    `v=cf3-standby; manifest_pq_standby=${k(12)}`,
  ]);
  assert.deepEqual(dup.duplicates, ["v=cf3-standby"]);

  const bad = parseDnsPins([`v=cf99; foo=${k(1)}`]);
  assert.equal(bad.malformed.length, 1);
});

test("resolveDnssecPins permits a split ONLY on manifest_pq pending handover verification", async () => {
  const k = (n) => b64urlEncode(sha256(utf8Bytes(`s-${n}`)));
  const base = [
    `v=cf1; manifest=${k(1)}; online=${k(2)}`,
    `v=cf2-roles; log=${k(7)}; assets=${k(8)}; challenge=${k(9)}`,
    `v=cf3-standby; manifest_pq_standby=${k(11)}`,
  ];
  const makeResp = (manifestPq, extra = []) =>
    new Response(
      JSON.stringify({
        Status: 0,
        AD: true,
        Answer: [
          ...base,
          `v=cf2-pq; manifest_pq=${manifestPq}; online_pq=${k(4)}; log_pq=${k(5)}; assets_pq=${k(6)}`,
          ...extra,
        ].map((d) => ({ name: "_candlefish-keys.example.test.", type: 16, data: `"${d}"` })),
      }),
      { status: 200 }
    );

  const splitFetch = async (url) =>
    url.includes("cloudflare") ? makeResp(k(3), [`v=cf3-next; manifest_pq_next=${k(13)}`]) : makeResp(k(13));
  const res = await resolveDnssecPins("_candlefish-keys.example.test", { fetchImpl: splitFetch });
  assert.equal(res.ok, true);
  assert.equal(res.splitManifestPq, true);
  assert.deepEqual(new Set(res.manifestPqKids), new Set([k(3), k(13)]));
  assert.equal(res.nextKid, k(13));

  // Splitting on online_pq MUST fail closed!
  const badSplitFetch = async (url) =>
    new Response(
      JSON.stringify({
        Status: 0,
        AD: true,
        Answer: [
          ...base,
          `v=cf2-pq; manifest_pq=${k(3)}; online_pq=${url.includes("cloudflare") ? k(4) : k(99)}; log_pq=${k(5)}; assets_pq=${k(6)}`,
        ].map((d) => ({ name: "_candlefish-keys.example.test.", type: 16, data: `"${d}"` })),
      }),
      { status: 200 }
    );
  const badRes = await resolveDnssecPins("_candlefish-keys.example.test", { fetchImpl: badSplitFetch });
  assert.equal(badRes.ok, false);
});

test("verifyManifestHandover verifies planned rotation and standby recovery and rejects forged/expired/self-promoted handovers", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("Node build lacks native ML-DSA-65");
  const slhFix = isNativeSlh128sSupported() ? nativeSlhTestKeys() : null;

  const ed = Array.from({ length: 5 }, genEd);
  const oldPq = genPq();
  const newPq = genPq();
  const standbyPq = genPq();
  const otherPq = Array.from({ length: 3 }, genPq);

  const slhKid = slhFix ? slhJwkThumbprintFromRaw(slhFix.raw) : null;
  const slhJwk = slhFix ? { alg: SLH_ALG, kty: "AKP", pub: b64urlEncode(slhFix.raw), kid: slhKid, use: "sig" } : null;

  const jwks = {
    keys: ed.map((k) => k.jwk),
    pq_keys: [newPq.jwk, ...otherPq.map((k) => k.jwk)],
    ...(slhJwk ? { slh_keys: [slhJwk] } : {}),
    standby_keys: [{ ...standbyPq.jwk, role: "manifest_standby", purpose: "recovery_only" }],
    retired_keys: [{ ...oldPq.jwk, role: "manifest_pq", retired_at: 1798000010, replaced_by: newPq.kid }],
  };
  assert.equal(validateJwksHandoverKeys(jwks).ok, true);

  const activeEdKey = await importEd25519PublicJwk(ed[0].jwk);
  const activeSlh = slhFix ? { pub: slhFix.raw, kid: slhKid } : null;

  const buildHandover = (purpose, overrides = {}) => {
    const stmt = {
      v: 1,
      iss: "did:web:handover.test",
      purpose,
      role: "manifest_pq",
      alg: PQ_ALG,
      from: oldPq.kid,
      to: newPq.kid,
      last_sth_sha256: sha256Hex(utf8Bytes("previous-sth")),
      sequence: 1,
      iat: 1798000010,
      not_after: 1798086410,
      ...overrides,
    };
    const typ = purpose === "rotate" ? HANDOVER_ROTATE_TYP : HANDOVER_RECOVER_TYP;
    const votes = {
      ...(purpose === "rotate"
        ? { old: signJws(oldPq.privateKey, makePqProtectedHeaderB64u(typ, oldPq.kid), stmt) }
        : { standby: signJws(standbyPq.privateKey, makePqProtectedHeaderB64u(typ, standbyPq.kid), stmt) }),
      new: signJws(newPq.privateKey, makePqProtectedHeaderB64u(typ, newPq.kid), stmt),
      ed: signJws(ed[0].privateKey, makeProtectedHeaderB64u(typ, ed[0].kid), stmt),
      ...(slhFix ? { slh: signJws(slhFix.privateKey, makeProtectedHeaderB64u(typ, slhKid, SLH_ALG), stmt) } : {}),
    };
    return { statement: stmt, votes };
  };

  // 1. Planned rotation verifies
  const rotManifest = { issuer: "did:web:handover.test", iat: 1798000020, history: ["previous-sth"], handover: buildHandover("rotate") };
  const rotRes = await verifyManifestHandover({
    manifest: rotManifest,
    jwks,
    expectedIss: "did:web:handover.test",
    activeEdKey,
    activeEdKid: ed[0].kid,
    activePq: { pub: newPq.raw, kid: newPq.kid },
    activeSlh,
    dnsStandbyKid: standbyPq.kid,
    dnsNextKid: newPq.kid,
  });
  assert.equal(rotRes.ok, true);
  assert.equal(rotRes.purpose, "rotate");
  assert.equal(rotRes.from, oldPq.kid);
  assert.equal(rotRes.to, newPq.kid);

  // Pinned-key check transitions seamlessly from oldPq to newPq with valid handover, fails without it
  const pinned = {
    "handover.test": {
      ed25519: { manifest: ed[0].kid, online: ed[1].kid, log: ed[2].kid, assets: ed[3].kid, challenge: ed[4].kid },
      ml_dsa_65: { manifest: oldPq.kid, online: otherPq[0].kid, log: otherPq[1].kid, assets: otherPq[2].kid },
      ...(slhKid ? { slh_dsa_sha2_128s: { manifest: slhKid } } : {}),
    },
  };
  const edByRole = { manifest: ed[0].jwk, online: ed[1].jwk, log: ed[2].jwk, assets: ed[3].jwk, challenge: ed[4].jwk };
  const pqByRole = { manifest: newPq, online: otherPq[0], log: otherPq[1], assets: otherPq[2] };
  assert.equal(checkPinnedSiteKeys("handover.test", { v3: true, jwks, edByRole, pqByRole, knownSiteKeys: pinned, handover: rotRes }).ok, true);
  assert.equal(checkPinnedSiteKeys("handover.test", { v3: true, jwks, edByRole, pqByRole, knownSiteKeys: pinned, handover: null }).ok, false);

  // 2. Emergency standby recovery verifies
  const recManifest = { issuer: "did:web:handover.test", iat: 1798000020, history: ["previous-sth"], handover: buildHandover("recover") };
  const recRes = await verifyManifestHandover({
    manifest: recManifest,
    jwks,
    expectedIss: "did:web:handover.test",
    activeEdKey,
    activeEdKid: ed[0].kid,
    activePq: { pub: newPq.raw, kid: newPq.kid },
    activeSlh,
    dnsStandbyKid: standbyPq.kid,
  });
  assert.equal(recRes.ok, true);
  assert.equal(recRes.purpose, "recover");
  assert.equal(recRes.standbyKid, standbyPq.kid);

  // 3. Negative checks
  const unpinnedRecRes = await verifyManifestHandover({
    manifest: recManifest,
    jwks,
    expectedIss: "did:web:handover.test",
    activeEdKey,
    activeEdKid: ed[0].kid,
    activePq: { pub: newPq.raw, kid: newPq.kid },
    activeSlh,
    dnsStandbyKid: null,
  });
  assert.equal(unpinnedRecRes.ok, false);
  assert.equal(unpinnedRecRes.error, "recovery_requires_pinned_standby");

  const emptyHistRes = await verifyManifestHandover({
    manifest: { ...rotManifest, history: [] },
    jwks,
    expectedIss: "did:web:handover.test",
    activeEdKey,
    activeEdKid: ed[0].kid,
    activePq: { pub: newPq.raw, kid: newPq.kid },
    activeSlh,
    dnsStandbyKid: standbyPq.kid,
  });
  assert.equal(emptyHistRes.ok, false);
  assert.equal(emptyHistRes.error, "handover_requires_non_empty_history");

  const wrongHistRes = await verifyManifestHandover({
    manifest: { ...rotManifest, history: ["other-sth"] },
    jwks,
    expectedIss: "did:web:handover.test",
    activeEdKey,
    activeEdKid: ed[0].kid,
    activePq: { pub: newPq.raw, kid: newPq.kid },
    activeSlh,
    dnsStandbyKid: standbyPq.kid,
  });
  assert.equal(wrongHistRes.ok, false);
  assert.equal(wrongHistRes.error, "handover_last_sth_sha256_mismatch");

  const expiredRes = await verifyManifestHandover({
    manifest: { ...rotManifest, iat: 1798090000 },
    jwks,
    expectedIss: "did:web:handover.test",
    activeEdKey,
    activeEdKid: ed[0].kid,
    activePq: { pub: newPq.raw, kid: newPq.kid },
    activeSlh,
  });
  assert.equal(expiredRes.ok, false);
  assert.equal(expiredRes.error, "handover_outside_window");

  const overlongRes = await verifyManifestHandover({
    manifest: { issuer: "did:web:handover.test", iat: 1798000020, history: ["previous-sth"], handover: buildHandover("rotate", { not_after: 1798000010 + 8 * 86400 }) },
    jwks,
    expectedIss: "did:web:handover.test",
    activeEdKey,
    activeEdKid: ed[0].kid,
    activePq: { pub: newPq.raw, kid: newPq.kid },
    activeSlh,
  });
  assert.equal(overlongRes.ok, false);

  const badNextRes = await verifyManifestHandover({
    manifest: rotManifest,
    jwks,
    expectedIss: "did:web:handover.test",
    activeEdKey,
    activeEdKid: ed[0].kid,
    activePq: { pub: newPq.raw, kid: newPq.kid },
    activeSlh,
    dnsNextKid: oldPq.kid,
  });
  assert.equal(badNextRes.ok, false);
  assert.equal(badNextRes.error, "handover_dns_next_mismatch");

  // Standby key attempting self-promotion fails JWKS validation
  const badJwks = { ...jwks, pq_keys: [standbyPq.jwk, ...otherPq.map((k) => k.jwk)] };
  assert.equal(validateJwksHandoverKeys(badJwks).ok, false);
});
