import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createPrivateKey, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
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
  merkleLeafHash,
  merkleTreeHead,
  PQ_ALG,
  pqJwkThumbprintFromRaw,
  sha256,
  sha256Hex,
  SIG_POLICY_V3,
  SLH_ALG,
  slhJwkThumbprintFromRaw,
  utf8Bytes,
  validateJwksHandoverKeys,
  verifyManifestHandover,
  verifySlhCompactJws,
} from "../lib/crypto.mjs";
import { checkPinnedSiteKeys, checkPinnedSiteKeysAt, parseDnsPins, resolveDnssecPins, verifySite } from "../lib/verify.mjs";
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
  // Direct callers fail closed (ok: false, pins: null); split descriptor is explicit for handover-aware verification.
  assert.equal(res.ok, false);
  assert.equal(res.pins, null);
  assert.equal(res.splitManifestPq, true);
  assert.ok(res.splitPins);
  assert.deepEqual(new Set(res.manifestPqKids), new Set([k(3), k(13)]));
  assert.equal(res.standbyKid, k(11));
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
  // Inside the window of the handovers below.
  t.mock.timers.enable({ apis: ["Date"], now: 1798000030_000 });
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
  assert.equal(rotRes.open, true);
  for (const open of [false, undefined, "yes"]) {
    const { ok, detail } = checkPinnedSiteKeys("handover.test", { v3: true, jwks, edByRole, pqByRole, knownSiteKeys: pinned, handover: { ...rotRes, open } });
    assert.deepEqual([ok, /window|ended on/.test(detail)], [false, open === false]);
  }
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

  // Built-in pin check MUST reject recovery when no built-in ml_dsa_65_standby pin exists or when it disagrees!
  assert.equal(checkPinnedSiteKeys("handover.test", { v3: true, jwks, edByRole, pqByRole, knownSiteKeys: pinned, handover: recRes }).ok, false);
  const pinnedWrongStandby = { "handover.test": { ...pinned["handover.test"], ml_dsa_65_standby: otherPq[0].kid } };
  assert.equal(checkPinnedSiteKeys("handover.test", { v3: true, jwks, edByRole, pqByRole, knownSiteKeys: pinnedWrongStandby, handover: recRes }).ok, false);
  const pinnedWithStandby = { "handover.test": { ...pinned["handover.test"], ml_dsa_65_standby: standbyPq.kid } };
  assert.equal(checkPinnedSiteKeys("handover.test", { v3: true, jwks, edByRole, pqByRole, knownSiteKeys: pinnedWithStandby, handover: recRes }).ok, true);

  // verifySlhCompactJws rejects unknown expectedTyp
  if (slhFix) {
    const badTypRes = verifySlhCompactJws(slhFix.raw, makeProtectedHeaderB64u("cf-other+jwt", slhKid, SLH_ALG), "e30", "a.b.c", { expectedTyp: "cf-other+jwt" });
    assert.equal(badTypRes.ok, false);
    assert.equal(badTypRes.error, "invalid_slh_header");
  }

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

test("verifySite end-to-end wires handover across rotate, recover, split DNS, pre-announced cf3-next, and manifest failure", async (t) => {
  if (!isNativeMlDsa65Supported()) return t.skip("Node build lacks native ML-DSA-65");
  const slhFix = isNativeSlh128sSupported() ? nativeSlhTestKeys() : null;

  // The handovers below are open from 1798000010 to 1798086410.
  t.mock.timers.enable({ apis: ["Date"], now: 1798000030_000 });
  const host = "e2e-handover.test";
  const did = `did:web:${host}`;
  const ed = Array.from({ length: 5 }, genEd);
  const oldPq = genPq();
  const newPq = genPq();
  const thirdPq = genPq();
  const standbyPq = genPq();
  const otherPq = Array.from({ length: 3 }, genPq);
  const slhKid = slhFix ? slhJwkThumbprintFromRaw(slhFix.raw) : null;
  const slhJwk = slhFix ? { alg: SLH_ALG, kty: "AKP", pub: b64urlEncode(slhFix.raw), kid: slhKid, use: "sig" } : null;

  const edRoles = ["manifest", "online", "log", "assets", "challenge"];
  const pqRoles = ["manifest", "online", "log", "assets"];
  const docBody = "# Hello\n";
  const docBytes = utf8Bytes(docBody);
  const entry = { path: "/index.md", type: "text/markdown", len: docBytes.length, sha256: sha256Hex(docBytes) };
  const rootHex = Buffer.from(merkleTreeHead([merkleLeafHash(utf8Bytes(canonicalJson(entry)))])).toString("hex");
  const prevSth = signJws(ed[0].privateKey, makeProtectedHeaderB64u("cf-sth+jwt", ed[0].kid), {
    v: 1, iss: did, iat: 1798000000, size: 1, root: rootHex,
    history_sha256: b64urlEncode(sha256(utf8Bytes(canonicalJson([])))),
    sig: { kids: [ed[0].kid, oldPq.kid], policy: SIG_POLICY_V3 },
    ...(slhKid ? { sig_slh: { alg: SLH_ALG, kid: slhKid } } : {}),
  });
  const history = [prevSth];

  const buildScenario = ({
    activeManifestPq = newPq,
    includeStandbyRetired = true,
    handoverPurpose = "rotate",
    tamperHandover = false,
    cfDnsPq = oldPq.kid,
    ggDnsPq = newPq.kid,
    cfNext = newPq.kid,
    ggNext = null,
    includeStandbyPin = true,
    manifestStatus = 200,
    authenticated = true,
  } = {}) => {
    const pqList = [activeManifestPq, ...otherPq];
    const jwks = {
      sig_policy: { current: SIG_POLICY_V3 },
      keys: ed.map((k) => k.jwk),
      pq_keys: pqList.map((k) => k.jwk),
      ...(slhJwk ? { slh_keys: [slhJwk] } : {}),
      ...(includeStandbyRetired
        ? {
            standby_keys: [{ ...standbyPq.jwk, role: "manifest_standby", purpose: "recovery_only" }],
            retired_keys: [{ ...oldPq.jwk, role: "manifest_pq", retired_at: 1798000010, replaced_by: activeManifestPq.kid }],
          }
        : {}),
    };
    const didDoc = {
      id: did,
      verificationMethod: [
        ...ed.map((k, i) => ({ id: `${did}#${edRoles[i]}`, controller: did, publicKeyJwk: k.jwk })),
        ...pqList.map((k, i) => ({ id: `${did}#${pqRoles[i]}-pq`, controller: did, publicKeyJwk: k.jwk })),
      ],
    };
    const facts = {
      verification: {
        keys: ed.map((k, i) => ({ role: edRoles[i], alg: "Ed25519", kid: k.kid })),
        second_keys: pqList.map((k, i) => ({ role: pqRoles[i], alg: PQ_ALG, kid: k.kid })),
        ...(slhKid ? { third_keys: [{ role: "manifest", alg: SLH_ALG, kid: slhKid }] } : {}),
      },
    };
    const sthClaims = {
      v: 1, iss: did, iat: 1798000020, size: 1, root: rootHex,
      history_sha256: b64urlEncode(sha256(utf8Bytes(canonicalJson(history)))),
      sig: { kids: [ed[0].kid, activeManifestPq.kid], policy: SIG_POLICY_V3 },
      ...(slhKid ? { sig_slh: { alg: SLH_ALG, kid: slhKid } } : {}),
    };
    let handover;
    if (handoverPurpose) {
      const stmt = {
        v: 1, iss: did, purpose: handoverPurpose, role: "manifest_pq", alg: PQ_ALG,
        from: oldPq.kid, to: activeManifestPq.kid,
        last_sth_sha256: sha256Hex(utf8Bytes(prevSth)),
        sequence: 1, iat: 1798000010, not_after: 1798086410,
      };
      const typ = handoverPurpose === "rotate" ? HANDOVER_ROTATE_TYP : HANDOVER_RECOVER_TYP;
      const votes = {
        ...(handoverPurpose === "rotate"
          ? { old: signJws(oldPq.privateKey, makePqProtectedHeaderB64u(typ, oldPq.kid), stmt) }
          : { standby: signJws(standbyPq.privateKey, makePqProtectedHeaderB64u(typ, standbyPq.kid), stmt) }),
        new: signJws(activeManifestPq.privateKey, makePqProtectedHeaderB64u(typ, activeManifestPq.kid), stmt),
        ed: signJws(ed[0].privateKey, makeProtectedHeaderB64u(typ, ed[0].kid), stmt),
        ...(slhFix ? { slh: signJws(slhFix.privateKey, makeProtectedHeaderB64u(typ, slhKid, SLH_ALG), stmt) } : {}),
      };
      if (tamperHandover) {
        const parts = votes.new.split(".");
        const bad = Buffer.from(parts[2], "base64url");
        bad[0] ^= 0xff;
        votes.new = `${parts[0]}.${parts[1]}.${b64urlEncode(bad)}`;
      }
      handover = { statement: stmt, votes };
    }
    const manifest = {
      v: 1, issuer: did, iat: 1798000020, size: 1, root: rootHex, entries: [entry], history,
      sth: signJws(ed[0].privateKey, makeProtectedHeaderB64u("cf-sth+jwt", ed[0].kid), sthClaims),
      sth_pq: signJws(activeManifestPq.privateKey, makePqProtectedHeaderB64u("cf-sth+jwt", activeManifestPq.kid), sthClaims),
      ...(slhFix ? { sth_slh: signJws(slhFix.privateKey, makeProtectedHeaderB64u("cf-sth+jwt", slhKid, SLH_ALG), sthClaims) } : {}),
      ...(handover ? { handover } : {}),
    };
    const makeDns = (mpq, nextKid) => ({
      Status: 0,
      AD: true,
      Answer: [
        `v=cf1; manifest=${ed[0].kid}; online=${ed[1].kid}`,
        `v=cf2-pq; manifest_pq=${mpq}; online_pq=${otherPq[0].kid}; log_pq=${otherPq[1].kid}; assets_pq=${otherPq[2].kid}`,
        `v=cf2-roles; log=${ed[2].kid}; assets=${ed[3].kid}; challenge=${ed[4].kid}`,
        ...(slhKid ? [`v=cf3-slh; manifest_slh=${slhKid}`] : []),
        ...(includeStandbyPin ? [`v=cf3-standby; manifest_pq_standby=${standbyPq.kid}`] : []),
        ...(nextKid ? [`v=cf3-next; manifest_pq_next=${nextKid}`] : []),
      ].map((d) => ({ name: `_candlefish-keys.${host}.`, type: 16, data: `"${d}"` })),
    });
    const fetchImpl = async (url) => {
      if (url.includes("cloudflare-dns.com")) return Response.json({ ...makeDns(cfDnsPq, cfNext), AD: authenticated });
      if (url.includes("dns.google")) return Response.json(makeDns(ggDnsPq, ggNext));
      if (url.endsWith("/.well-known/jwks.json")) return Response.json(jwks);
      if (url.endsWith("/.well-known/did.json")) return Response.json(didDoc);
      if (url.endsWith("/facts.json")) return Response.json(facts);
      if (url.endsWith("/manifest.json")) {
        return manifestStatus === 200 ? Response.json(manifest) : new Response("err", { status: manifestStatus });
      }
      return new Response("not found", { status: 404 });
    };
    return { fetchImpl };
  };

  const pinnedBase = {
    [host]: {
      ed25519: { manifest: ed[0].kid, online: ed[1].kid, log: ed[2].kid, assets: ed[3].kid, challenge: ed[4].kid },
      ml_dsa_65: { manifest: oldPq.kid, online: otherPq[0].kid, log: otherPq[1].kid, assets: otherPq[2].kid },
      ...(slhKid ? { slh_dsa_sha2_128s: { manifest: slhKid } } : {}),
    },
  };
  const pinnedWithStandby = { [host]: { ...pinnedBase[host], ml_dsa_65_standby: standbyPq.kid } };
  const findCheck = (res, substr) => res.checks.find((c) => c.name.includes(substr));

  // 1. Split DNS + planned rotation verifies JWKS, DID, handover, built-in pin, DNSSEC, and cf2-pq
  const rotSplit = await verifySite(`https://${host}`, { fetchImpl: buildScenario().fetchImpl, knownSiteKeys: pinnedBase, skipRekor: true });
  assert.equal(findCheck(rotSplit, "standby_keys and retired_keys")?.ok, true);
  assert.equal(findCheck(rotSplit, "DID document agrees")?.ok, true);
  assert.equal(findCheck(rotSplit, "signed key handover verifies")?.ok, true);
  assert.equal(findCheck(rotSplit, "Pinned keys built into")?.ok, true);
  assert.equal(findCheck(rotSplit, "DNSSEC validation")?.ok, true);
  assert.equal(findCheck(rotSplit, "post-quantum pins")?.ok, true);

  // 2. Emergency recover verifies WITH built-in standby pin, FAILS WITHOUT it
  const recOk = await verifySite(`https://${host}`, { fetchImpl: buildScenario({ handoverPurpose: "recover", cfNext: null }).fetchImpl, knownSiteKeys: pinnedWithStandby, skipRekor: true });
  assert.equal(findCheck(recOk, "signed key handover verifies")?.ok, true);
  assert.equal(findCheck(recOk, "Pinned keys built into")?.ok, true);
  assert.equal(findCheck(recOk, "DNSSEC validation")?.ok, true);

  const recNoBuiltinPin = await verifySite(`https://${host}`, { fetchImpl: buildScenario({ handoverPurpose: "recover", cfNext: null }).fetchImpl, knownSiteKeys: pinnedBase, skipRekor: true });
  assert.equal(findCheck(recNoBuiltinPin, "Pinned keys built into")?.ok, false);

  // 3. Split DNS WITHOUT handover fails DNSSEC check closed
  const splitNoHo = await verifySite(`https://${host}`, { fetchImpl: buildScenario({ handoverPurpose: null }).fetchImpl, knownSiteKeys: pinnedBase, skipRekor: true });
  assert.equal(findCheck(splitNoHo, "DNSSEC validation")?.ok, false);

  // 4. Split DNS where one resolver returns a kid outside {from, to} fails closed
  const splitBadKid = await verifySite(`https://${host}`, { fetchImpl: buildScenario({ ggDnsPq: thirdPq.kid }).fetchImpl, knownSiteKeys: pinnedBase, skipRekor: true });
  assert.equal(findCheck(splitBadKid, "DNSSEC validation")?.ok, false);

  // 5. Forged handover fails handover, pin, and split DNS checks
  const forged = await verifySite(`https://${host}`, { fetchImpl: buildScenario({ tamperHandover: true }).fetchImpl, knownSiteKeys: pinnedBase, skipRekor: true });
  assert.equal(findCheck(forged, "signed key handover verifies")?.ok, false);
  assert.equal(findCheck(forged, "Pinned keys built into")?.ok, false);
  assert.equal(findCheck(forged, "DNSSEC validation")?.ok, false);

  // 6. Pre-announced v=cf3-next with NO handover yet passes when disjoint, fails when colliding with active key
  const preNextOk = await verifySite(`https://${host}`, {
    fetchImpl: buildScenario({ activeManifestPq: oldPq, includeStandbyRetired: false, handoverPurpose: null, cfDnsPq: oldPq.kid, ggDnsPq: oldPq.kid, cfNext: newPq.kid, ggNext: newPq.kid, includeStandbyPin: false }).fetchImpl,
    knownSiteKeys: pinnedBase,
    skipRekor: true,
  });
  assert.equal(findCheck(preNextOk, "DNSSEC validation")?.ok, true);
  assert.equal(findCheck(preNextOk, "post-quantum pins")?.ok, true);

  const preNextCollide = await verifySite(`https://${host}`, {
    fetchImpl: buildScenario({ activeManifestPq: oldPq, includeStandbyRetired: false, handoverPurpose: null, cfDnsPq: oldPq.kid, ggDnsPq: oldPq.kid, cfNext: oldPq.kid, ggNext: oldPq.kid, includeStandbyPin: false }).fetchImpl,
    knownSiteKeys: pinnedBase,
    skipRekor: true,
  });
  assert.equal(findCheck(preNextCollide, "post-quantum pins")?.ok, false);

  // 7. When /manifest.json fetch fails (HTTP 500), built-in pin and DNSSEC checks are still recorded
  const man500 = await verifySite(`https://${host}`, {
    fetchImpl: buildScenario({ activeManifestPq: oldPq, includeStandbyRetired: false, handoverPurpose: null, cfDnsPq: oldPq.kid, ggDnsPq: oldPq.kid, cfNext: null, includeStandbyPin: false, manifestStatus: 500 }).fetchImpl,
    knownSiteKeys: pinnedBase,
    skipRekor: true,
  });
  assert.equal(man500.ok, false);
  assert.equal(findCheck(man500, "Pinned keys built into")?.ok, true);
  assert.equal(findCheck(man500, "DNSSEC validation")?.ok, true);

  // 8. A handover takes whoever is still with the old key to the new one until the last second of its window, and then nobody
  const PINS = ["Pinned keys built into", "DNSSEC validation", "post-quantum pins"];
  const ask = async (scenario, known) => {
    const res = await verifySite(`https://${host}`, { fetchImpl: buildScenario(scenario).fetchImpl, knownSiteKeys: known, skipRekor: true });
    assert.equal(findCheck(res, "signed key handover verifies")?.ok, true, "the statement itself is a good one on any day");
    return { oks: PINS.map((name) => findCheck(res, name)?.ok), details: PINS.map((name) => findCheck(res, name)?.detail), handover: findCheck(res, "signed key handover verifies").detail };
  };
  const late = { cfDnsPq: oldPq.kid, ggDnsPq: oldPq.kid, cfNext: null }, moved = { cfDnsPq: newPq.kid, ggDnsPq: newPq.kid, cfNext: null };
  const newer = { [host]: { ...pinnedWithStandby[host], ml_dsa_65: { ...pinnedWithStandby[host].ml_dsa_65, manifest: newPq.kid } } };
  const OVER = new RegExp(`still names the key that was replaced \\(${oldPq.kid.slice(0, 12)}\\.\\.\\.\\), and the handover from it ended on 2026-12-24`);
  for (const handoverPurpose of ["rotate", "recover"]) {
    t.mock.timers.setTime(1798086410_000);
    const last = await ask({ ...late, handoverPurpose }, pinnedWithStandby);
    assert.deepEqual(last.oks, [true, true, true], `${handoverPurpose}: the last second`);
    assert.match(last.handover, /, until 2026-12-24T04:26Z$/);
    t.mock.timers.setTime(1798086411_000);
    const after = await ask({ ...late, handoverPurpose }, pinnedWithStandby);
    assert.deepEqual(after.oks, [false, true, false], `${handoverPurpose}: the second after it, with DNS and this tool on the old key`);
    assert.match(after.details[0], OVER);
    assert.match(after.details[0], /^This version .* Look for a newer version of this tool\.$/);
    assert.match(after.details[2], OVER);
    const split = await ask({ ...moved, cfDnsPq: oldPq.kid, handoverPurpose }, newer);
    assert.deepEqual(split.oks.slice(0, 2), [true, false], `${handoverPurpose}: and with one resolver on it`);
    assert.match(split.details[1], OVER);
    // What is wrong for another reason keeps that reason: an answer that DNSSEC does not vouch for, and a key that nobody handed over to.
    const why = async (scenario) => findCheck(await verifySite(`https://${host}`, { fetchImpl: buildScenario({ ...late, handoverPurpose, ...scenario }).fetchImpl, knownSiteKeys: newer, skipRekor: true }), "DNSSEC validation").detail;
    assert.match(await why({ authenticated: false }), /^DNSSEC validation failed/);
    assert.match(await why({ ggDnsPq: thirdPq.kid }), /^DNSSEC resolvers split on manifest_pq/);
    const done = await ask({ ...moved, handoverPurpose }, newer);
    assert.deepEqual(done.oks, [true, true, true], `${handoverPurpose}: whoever is with the new key needs no window`);
    assert.match(done.handover, /, ended 2026-12-24T04:26Z$/);
    assert.deepEqual((await ask({ ...moved, handoverPurpose }, pinnedWithStandby)).oks, [false, true, true], `${handoverPurpose}: DNS on the new key does not stand in for a newer version`);
  }

  // 9. check-cert and solve ask no resolver, and go by the same handover
  const keysAt = async (scenario, known, change = (site) => site) => {
    const { fetchImpl } = buildScenario(scenario);
    const json = async (path) => (await fetchImpl(`https://${host}${path}`)).json();
    return checkPinnedSiteKeysAt(`https://${host}`, { ...change({ jwks: await json("/.well-known/jwks.json"), facts: await json("/facts.json"), manifest: await json("/manifest.json") }), knownSiteKeys: known });
  };
  t.mock.timers.setTime(1798086410_000);
  assert.equal((await keysAt({}, pinnedBase)).ok, true);
  assert.equal((await keysAt({ handoverPurpose: "recover" }, pinnedWithStandby)).ok, true);
  assert.equal((await keysAt({ handoverPurpose: "recover" }, pinnedBase)).ok, false, "a recovery needs the standby key that is built in");
  assert.equal((await keysAt({ tamperHandover: true }, pinnedBase)).ok, false);
  assert.equal((await keysAt({ handoverPurpose: null }, pinnedBase)).ok, false);
  for (const manifest of [null, "no", { handover: null }]) assert.equal((await keysAt({}, pinnedBase, (site) => ({ ...site, manifest }))).ok, false, "without a manifest the keys have to be the ones that are built in");
  assert.equal((await keysAt({}, {})).known, false);
  // The handover is a good one, but not for whoever has changed another key with it. Then it is not the window that is at fault, on either day.
  const swapped = (site) => {
    const other = otherPq[0].kid, key = thirdPq.jwk;
    return { ...site, jwks: { ...site.jwks, pq_keys: site.jwks.pq_keys.map((jwk) => (jwk.kid === other ? key : jwk)) }, facts: JSON.parse(JSON.stringify(site.facts).replaceAll(other, key.kid)) };
  };
  const notOurs = /^These are not the keys this version knows\./;
  assert.match((await keysAt({}, pinnedBase, swapped)).detail, notOurs);
  // And a manifest key that cannot be read is a no, in words.
  const unread = await keysAt({}, pinnedBase, (site) => ({ ...site, jwks: { ...site.jwks, keys: site.jwks.keys.map((jwk) => (jwk.kid === ed[0].kid ? { ...jwk, x: "AA" } : jwk)) } }));
  assert.deepEqual([unread.ok, notOurs.test(unread.detail)], [false, true]);
  t.mock.timers.setTime(1798086411_000);
  assert.match((await keysAt({}, pinnedBase)).detail, OVER);
  assert.match((await keysAt({}, pinnedBase, swapped)).detail, notOurs);
  assert.equal((await keysAt({}, newer)).ok, true);

  // 10. The commands themselves, in a version that is built with these keys
  const folder = mkdtempSync(join(tmpdir(), "candlefish-sounding-"));
  const preload = `data:text/javascript,${encodeURIComponent(`
    import { readFileSync } from "node:fs";
    import { registerHooks } from "node:module";
    const { known, site, now } = JSON.parse(readFileSync(process.env.SITE_FILE, "utf8"));
    registerHooks({ load(url, context, next) {
      const loaded = next(url, context), own = "export const KNOWN_SITE_KEYS = Object.freeze({";
      if (!url.endsWith("/lib/verify.mjs")) return loaded;
      const text = String(loaded.source);
      if (text.split(own).length !== 2) throw new Error("the built-in keys are not where they were");
      return { ...loaded, source: text.replace(own, () => own + "..." + JSON.stringify(known) + ",") };
    } });
    Date.now = () => now * 1000;
    globalThis.fetch = async (url) => { const { pathname } = new URL(url); return Object.hasOwn(site, pathname) ? Response.json(site[pathname]) : new Response("none", { status: 404 }); };
  `)}`;
  const command = async (args, { scenario = {}, known, now = 1798000030, paths = ["/.well-known/jwks.json", "/facts.json", "/manifest.json"] }) => {
    const { fetchImpl } = buildScenario(scenario), site = {};
    for (const path of paths) site[path] = await (await fetchImpl(`https://${host}${path}`)).json();
    writeFileSync(join(folder, "site.json"), JSON.stringify({ known, site, now }));
    const cli = fileURLToPath(new URL("../bin/candlefish-sounding.mjs", import.meta.url));
    const { status, stderr } = spawnSync(process.execPath, ["--import", preload, cli, ...args, `https://${host}`], { encoding: "utf8", env: { ...process.env, SITE_FILE: join(folder, "site.json") } });
    assert.equal(status, 1);
    return stderr;
  };
  try {
    // Past the keys, a certificate that is none and a site without /mcp are what stops them.
    for (const [args, beyond] of [[["check-cert", "a.b.c"], /^Invalid cf-sig-v3 certificate/], [["solve"], /^HTTP 404 from https:\/\/e2e-handover\.test\/mcp/]]) {
      assert.match(await command(args, { known: pinnedBase }), beyond, `${args[0]}: an open handover takes it from the key it is built with to the new one`);
      assert.match(await command(args, { known: pinnedWithStandby, scenario: { handoverPurpose: "recover" } }), beyond);
      assert.match(await command(args, { known: pinnedBase, scenario: { handoverPurpose: "recover" } }), notOurs);
      assert.match(await command(args, { known: pinnedBase, scenario: { handoverPurpose: null } }), notOurs);
      assert.match(await command(args, { known: pinnedBase, now: 1798086411 }), OVER);
      assert.match(await command(args, { known: newer, now: 1798086411 }), beyond);
    }
    const bare = ["/.well-known/jwks.json", "/facts.json"];
    assert.match(await command(["check-cert", "a.b.c"], { known: newer, paths: bare }), /^Invalid cf-sig-v3 certificate/, "a certificate needs no manifest");
    assert.match(await command(["check-cert", "a.b.c"], { known: pinnedBase, paths: bare }), notOurs);
    assert.match(await command(["solve"], { known: newer, paths: bare }), /^HTTP 404 from https:\/\/e2e-handover\.test\/manifest\.json/);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
});
