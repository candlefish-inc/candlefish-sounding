/**
 * Zero-dependency cryptographic primitives for independent verification of
 * candlefish.ai documents, manifests, Sounding/Descent certificates,
 * FIPS-204 ML-DSA-65 companion signatures, and Sigstore Rekor anchors.
 */

import { createHash, createPublicKey, generateKeyPairSync, timingSafeEqual, verify as nodeVerify } from "node:crypto";

import { parseStrictJson } from "./strict-json.mjs";

const TE = new TextEncoder();
const TD = new TextDecoder("utf-8", { fatal: true });

export const ED25519_P = (1n << 255n) - 19n;
export const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;
export const MANIFEST_ANCHOR_PAYLOAD_TYPE = "application/vnd.candlefish.manifest-anchor+json";
export const LOG_ANCHOR_PAYLOAD_TYPE = "application/vnd.candlefish.sounding-log-anchor+json";

export const SIG_POLICY_V1 = "cf-sig-v1";
export const SIG_POLICY_V2 = "cf-sig-v2";
export const SIG_POLICY_V3 = "cf-sig-v3";
export const PQ_ALG = "ML-DSA-65";
export const PQ_PUBLIC_KEY_BYTES = 1952;
export const PQ_SIGNATURE_BYTES = 3309;
export const SLH_ALG = "SLH-DSA-SHA2-128s";
export const SLH_PUBLIC_KEY_BYTES = 32;
export const SLH_SIGNATURE_BYTES = 7856;
export const SLH_UNAVAILABLE_REASON =
  "This Node.js and OpenSSL build cannot verify SLH-DSA-SHA2-128s. Use a Node.js build with native SLH-DSA support (tested with Node.js 24.22.1 and OpenSSL 3.5.9).";
export const ML_DSA_65_UNAVAILABLE_REASON =
  "This Node.js and OpenSSL build cannot verify ML-DSA-65 signatures. Use Node.js 24.7 or newer with OpenSSL 3.5 or newer.";

// Official Sigstore Rekor v1 public key (logID c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d).
export const REKOR_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----
`;

const ED25519_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

// SubjectPublicKeyInfo DER prefix for ML-DSA-65 (RFC 9881, OID 2.16.840.1.101.3.4.3.18).
const PQ_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
  0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
]);

let nativeMlDsa65Cached = null;
let nativeSlh128sCached = null;

export function isNativeSlh128sSupported() {
  if (nativeSlh128sCached !== null) return nativeSlh128sCached;
  try {
    createPublicKey({ key: { kty: "AKP", alg: SLH_ALG, pub: Buffer.alloc(32).toString("base64url") }, format: "jwk" });
    return (nativeSlh128sCached = true);
  } catch {
    return (nativeSlh128sCached = false);
  }
}

export function slhJwkThumbprintFromRaw(raw) {
  return b64urlEncode(sha256(utf8Bytes(canonicalJson({ alg: SLH_ALG, kty: "AKP", pub: b64urlEncode(raw) }))));
}

export function slhPublicBytesFromJwk(jwk) {
  if (!jwk || typeof jwk !== "object" || Array.isArray(jwk) || jwk.kty !== "AKP" || jwk.alg !== SLH_ALG) return null;
  if (Object.keys(jwk).some((key) => !["alg", "kty", "pub", "kid", "use", "key_ops", "role"].includes(key))) return null;
  if (jwk.use !== undefined && jwk.use !== "sig") return null;
  if (jwk.role !== undefined && jwk.role !== "manifest") return null;
  if (jwk.key_ops !== undefined && (!Array.isArray(jwk.key_ops) || jwk.key_ops.length !== 1 || jwk.key_ops[0] !== "verify")) return null;
  if (typeof jwk.pub !== "string" || jwk.pub.length !== 43 || typeof jwk.kid !== "string" || jwk.kid.length !== 43) return null;
  const pub = b64urlDecode(jwk.pub);
  return pub?.length === SLH_PUBLIC_KEY_BYTES && slhJwkThumbprintFromRaw(pub) === jwk.kid ? pub : null;
}

/** FIPS 205 pure mode with an empty context. OpenSSL adds the domain separator. */
export function verifySlh128s(rawPub32, message, signature) {
  if (!(rawPub32 instanceof Uint8Array) || rawPub32.length !== SLH_PUBLIC_KEY_BYTES ||
      !(signature instanceof Uint8Array) || signature.length !== SLH_SIGNATURE_BYTES) return false;
  try {
    const key = createPublicKey({ key: { kty: "AKP", alg: SLH_ALG, pub: b64urlEncode(rawPub32) }, format: "jwk" });
    return nodeVerify(null, message, key, signature);
  } catch {
    return false;
  }
}

export const HANDOVER_ROTATE_TYP = "cf-rotation+jwt";
export const HANDOVER_RECOVER_TYP = "cf-recovery+jwt";
export const HANDOVER_MAX_WINDOW_SECONDS = 7 * 86400;
const ALLOWED_SLH_TYPS = new Set(["cf-sth+jwt", HANDOVER_ROTATE_TYP, HANDOVER_RECOVER_TYP]);

export function verifySlhCompactJws(rawPub32, expectedHeaderB64u, expectedPayloadB64u, token, { expectedTyp = "cf-sth+jwt" } = {}) {
  const fail = (error) => ({ ok: false, verifiedMath: false, error });
  if (!ALLOWED_SLH_TYPS.has(expectedTyp)) return fail("invalid_slh_header");
  if (!(rawPub32 instanceof Uint8Array) || rawPub32.length !== SLH_PUBLIC_KEY_BYTES) return fail("invalid_slh_key");
  if (typeof token !== "string" || token.length > 32768) return fail("malformed_slh_jws");
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0].length > 1024 || parts[1].length > 16384 || parts.some((p) => !p || b64urlDecode(p) === null)) return fail("malformed_slh_jws");
  const [h, p, s] = parts;
  if (h !== expectedHeaderB64u || p !== expectedPayloadB64u) return fail("slh_header_or_payload_mismatch");
  // Do not let a caller supply a noncanonical or differently typed expected header.
  if (h !== makeProtectedHeaderB64u(expectedTyp, slhJwkThumbprintFromRaw(rawPub32), SLH_ALG)) return fail("invalid_slh_header");
  const signature = b64urlDecode(s);
  if (signature.length !== SLH_SIGNATURE_BYTES) return fail("invalid_slh_sig_length");
  if (!isNativeSlh128sSupported()) return { ...fail("slh_unavailable"), reason: SLH_UNAVAILABLE_REASON };
  const ok = verifySlh128s(rawPub32, utf8Bytes(`${h}.${p}`), signature);
  return { ok, verifiedMath: ok, error: ok ? null : "invalid_slh_signature" };
}

/** Check the third signature, declaration, public key, and trusted DNS pin.
 * The caller must also verify the classical and ML-DSA signatures on this head.
 */
const plainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const count = (v) => Number.isSafeInteger(v) && v >= 0;
const kidShape = (v) => typeof v === "string" && v.length === 43 && b64urlDecode(v)?.length === 32;
const onlyMembers = (v, names) => plainObject(v) && Object.keys(v).every((k) => names.includes(k));

/** Decode every JWS part before using any claim, with the same bounds in each verifier. */
function readHeadToken(token, strict = true) {
  if (typeof token !== "string" || token.length > 32768) throw new Error("malformed_sth_jws");
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0].length > 1024 || parts[1].length > 16384 || parts.some((p) => !p || b64urlDecode(p) === null)) throw new Error("malformed_sth_jws");
  const header = parseStrictJson(utf8Decode(b64urlDecode(parts[0])), 1024);
  const claims = parseStrictJson(utf8Decode(b64urlDecode(parts[1])), 16384);
  if (!plainObject(header) || !plainObject(claims)) throw new Error("invalid_sth_payload");
  if (!strict) return { parts, header, claims };
  if (b64urlEncode(utf8Bytes(canonicalJson(header))) !== parts[0]) throw new Error("noncanonical_sth_header");
  if (b64urlEncode(utf8Bytes(canonicalJson(claims))) !== parts[1]) throw new Error("noncanonical_sth_payload");
  if (Object.keys(header).sort().join(",") !== "alg,kid,typ" || header.typ !== "cf-sth+jwt" || !kidShape(header.kid)) throw new Error("invalid_sth_header");
  return { parts, header, claims };
}

export function verifyManifestSlh(manifest, jwks, options = {}) {
  const fail = (error) => ({ ok: false, verifiedMath: false, error });
  try {
    if (!plainObject(options)) return fail("invalid_options");
    const { dnsKid = null } = options;
    const dnsRequired = dnsKid !== null && dnsKid !== undefined;
    if (dnsRequired && !kidShape(dnsKid)) return fail("invalid_slh_dns_key");
    if (!plainObject(jwks)) return fail("invalid_slh_key_set");
    if (!plainObject(manifest)) return fail("invalid_manifest_schema");
    // The caller verifies the existing signature pair. Only a third-signature
    // declaration or trusted requirement activates this extension's schema.
    const declared = Object.hasOwn(readHeadToken(manifest.sth, false).claims, "sig_slh");
    const present = Object.hasOwn(manifest, "sth_slh");
    const hasKeys = Object.hasOwn(jwks, "slh_keys");
    if (!present && !declared && !dnsRequired && !hasKeys) return { ok: true, verifiedMath: false, error: null };
    if ((declared || dnsRequired || hasKeys) && !present) return fail("third_signature_required");
    if (!onlyMembers(manifest, ["v", "issuer", "iat", "size", "root", "sth", "sth_pq", "sth_slh", "entries", "history", "handover"])) return fail("invalid_manifest_schema");
    if (Object.hasOwn(manifest, "handover") && !plainObject(manifest.handover)) return fail("invalid_manifest_schema");
    const { parts, header, claims } = readHeadToken(manifest.sth);
    const payload = parts[1];
    if (!["Ed25519", "EdDSA"].includes(header.alg) || b64urlDecode(parts[2]).length !== 64) return fail("invalid_sth_header_or_signature");
    if (!onlyMembers(claims, ["v", "iss", "iat", "size", "root", "history_sha256", "sig", "sig_slh"]) ||
        claims.v !== 1 || typeof claims.iss !== "string" || !claims.iss.startsWith("did:web:") ||
        !count(claims.iat) || !count(claims.size) || typeof claims.root !== "string" || !/^[0-9a-f]{64}$/.test(claims.root)) return fail("invalid_sth_schema");
    if (manifest.v !== claims.v || manifest.issuer !== claims.iss || manifest.iat !== claims.iat || manifest.size !== claims.size || manifest.root !== claims.root ||
        !Array.isArray(manifest.entries) || !Array.isArray(manifest.history) || manifest.entries.length > 100000 || manifest.history.length > 100000 ||
        !manifest.history.every((t) => typeof t === "string" && t.length <= 32768) ||
        manifest.history.reduce((n, t) => n + t.length, 0) > 4 * 1024 * 1024 ||
        manifest.entries.length !== manifest.size || manifest.entries.some((e) => !onlyMembers(e, ["path", "type", "len", "sha256"]) ||
          typeof e.path !== "string" || !e.path.startsWith("/") || e.path.startsWith("//") || typeof e.type !== "string" || !e.type || !count(e.len) ||
          typeof e.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(e.sha256))) return fail("invalid_manifest_schema");
    if (claims.sig !== undefined) {
      const sig = claims.sig;
      if (!onlyMembers(sig, ["policy", "kids"]) || ![SIG_POLICY_V2, SIG_POLICY_V3].includes(sig.policy) || !Array.isArray(sig.kids) || sig.kids.length !== 2 || !sig.kids.every(kidShape) || sig.kids[0] !== header.kid) return fail("invalid_sig_claim");
      if (!Object.hasOwn(manifest, "sth_pq")) return fail("second_signature_required");
    }
    if (Object.hasOwn(manifest, "sth_pq")) {
      const pq = readHeadToken(manifest.sth_pq);
      if (pq.parts[1] !== payload || pq.header.alg !== PQ_ALG || b64urlDecode(pq.parts[2]).length !== PQ_SIGNATURE_BYTES || pq.header.kid !== claims.sig?.kids[1]) return fail("pq_header_or_payload_mismatch");
    }
    if (!kidShape(claims.history_sha256) || claims.history_sha256 !== b64urlEncode(sha256(utf8Bytes(canonicalJson(manifest.history))))) return fail("invalid_history_hash");
    if (hasKeys && (!Array.isArray(jwks.slh_keys) || jwks.slh_keys.length !== 1 || !slhPublicBytesFromJwk(jwks.slh_keys[0]))) return fail("invalid_slh_key_set");
    const claim = claims.sig_slh;
    if (!declared || !plainObject(claim) || Object.keys(claim).sort().join(",") !== "alg,kid" || claim.alg !== SLH_ALG || !kidShape(claim.kid)) return fail("invalid_sig_slh_claim");
    if (dnsRequired && dnsKid !== claim.kid) return fail("slh_dns_key_mismatch");
    if (!Array.isArray(jwks.slh_keys) || jwks.slh_keys.length !== 1) return fail("invalid_slh_key_set");
    const key = jwks.slh_keys[0];
    const pub = slhPublicBytesFromJwk(key);
    if (!pub || key.kid !== claim.kid) return fail("invalid_slh_key");
    return verifySlhCompactJws(pub, makeProtectedHeaderB64u("cf-sth+jwt", key.kid, SLH_ALG), payload, manifest.sth_slh);
  } catch (error) {
    return fail(error instanceof Error && /^[a-z_]+$/.test(error.message) ? error.message : "malformed_manifest");
  }
}

/**
 * Verify a manifest's signed key handover statement and co-signatures.
 *
 * Note on history binding: `statement.last_sth_sha256` is bound to
 * `manifest.history[manifest.history.length - 1]`, so a handover statement
 * authenticates one rotation or recovery release; subsequent releases either
 * drop `handover` once DNS pins match or carry a freshly signed statement
 * anchored to their immediate predecessor.
 */
export function standbyPublicBytesFromJwk(jwk) {
  if (!plainObject(jwk)) return null;
  if (!onlyMembers(jwk, ["kty", "alg", "pub", "kid", "use", "role", "purpose"])) return null;
  if (jwk.use !== "sig" || jwk.role !== "manifest_standby" || jwk.purpose !== "recovery_only") return null;
  return pqPublicBytesFromJwk(jwk);
}

export function retiredPqKeyFromJwk(jwk) {
  if (!plainObject(jwk)) return null;
  if (!onlyMembers(jwk, ["kty", "alg", "pub", "kid", "use", "role", "retired_at", "replaced_by"])) return null;
  if (jwk.use !== "sig" || jwk.role !== "manifest_pq" || !count(jwk.retired_at) || !kidShape(jwk.replaced_by) || jwk.replaced_by === jwk.kid) return null;
  const pub = pqPublicBytesFromJwk(jwk);
  return pub ? { pub, jwk } : null;
}

export function validateJwksHandoverKeys(jwks) {
  const standbyByKid = new Map();
  const retiredByKid = new Map();
  const activeKids = new Set();
  for (const name of ["keys", "pq_keys", "slh_keys"]) {
    if (!Array.isArray(jwks?.[name])) continue;
    for (const k of jwks[name]) {
      if (plainObject(k) && typeof k.kid === "string") activeKids.add(k.kid);
    }
  }
  if (Object.hasOwn(jwks || {}, "standby_keys")) {
    const list = jwks.standby_keys;
    if (!Array.isArray(list) || list.length < 1 || list.length > 4) return { ok: false, error: "invalid_standby_keys", standbyByKid, retiredByKid };
    for (const k of list) {
      const pub = standbyPublicBytesFromJwk(k);
      if (!pub || activeKids.has(k.kid) || standbyByKid.has(k.kid)) return { ok: false, error: "invalid_standby_key", standbyByKid, retiredByKid };
      standbyByKid.set(k.kid, { pub, jwk: k });
    }
  }
  if (Object.hasOwn(jwks || {}, "retired_keys")) {
    const list = jwks.retired_keys;
    if (!Array.isArray(list) || list.length < 1 || list.length > 32) return { ok: false, error: "invalid_retired_keys", standbyByKid, retiredByKid };
    for (const k of list) {
      const parsed = retiredPqKeyFromJwk(k);
      if (!parsed || activeKids.has(k.kid) || standbyByKid.has(k.kid) || retiredByKid.has(k.kid)) return { ok: false, error: "invalid_retired_key", standbyByKid, retiredByKid };
      retiredByKid.set(k.kid, parsed);
    }
  }
  return { ok: true, standbyByKid, retiredByKid };
}

export async function verifyManifestHandover({
  manifest,
  jwks,
  expectedIss,
  activeEdKey,
  activeEdKid,
  activePq,
  activeSlh = null,
  dnsStandbyKid = null,
  dnsNextKid = null,
  mlDsa65Supported = isNativeMlDsa65Supported(),
  now = Math.floor(Date.now() / 1000),
}) {
  const fail = (error, reason) => ({ ok: false, error, ...(reason ? { reason } : {}) });
  const ho = manifest?.handover;
  if (!plainObject(ho) || !onlyMembers(ho, ["statement", "votes"]) || !plainObject(ho.statement) || !plainObject(ho.votes)) {
    return fail("invalid_handover_shape");
  }
  const st = ho.statement;
  const req = ["v", "iss", "purpose", "role", "alg", "from", "to", "last_sth_sha256", "sequence", "iat", "not_after"];
  if (Object.keys(st).length !== req.length || req.some((k) => !Object.hasOwn(st, k))) return fail("invalid_handover_statement_fields");
  if (
    st.v !== 1 ||
    st.iss !== expectedIss ||
    (st.purpose !== "rotate" && st.purpose !== "recover") ||
    st.role !== "manifest_pq" ||
    st.alg !== PQ_ALG ||
    !kidShape(st.from) ||
    !kidShape(st.to) ||
    st.from === st.to ||
    typeof st.last_sth_sha256 !== "string" ||
    !/^[0-9a-f]{64}$/.test(st.last_sth_sha256) ||
    !Number.isSafeInteger(st.sequence) ||
    st.sequence < 1 ||
    !count(st.iat) ||
    !count(st.not_after) ||
    st.not_after <= st.iat ||
    st.not_after - st.iat > HANDOVER_MAX_WINDOW_SECONDS
  ) {
    return fail("invalid_handover_statement");
  }
  if (!Array.isArray(manifest.history) || manifest.history.length === 0 || typeof manifest.history[manifest.history.length - 1] !== "string") {
    return fail("handover_requires_non_empty_history");
  }
  const prevSthHex = Buffer.from(sha256(utf8Bytes(manifest.history[manifest.history.length - 1]))).toString("hex");
  if (prevSthHex !== st.last_sth_sha256) {
    return fail("handover_last_sth_sha256_mismatch");
  }
  if (!count(manifest.iat) || manifest.iat > st.not_after || st.iat > manifest.iat + 60) {
    return fail("handover_outside_window");
  }
  const hoKeys = validateJwksHandoverKeys(jwks);
  if (!hoKeys.ok) return fail(hoKeys.error);
  const { standbyByKid, retiredByKid } = hoKeys;
  if (!activeEdKey || !activeEdKid || !activePq?.pub || !activePq?.kid) return fail("missing_active_manifest_keys");
  if (st.to !== activePq.kid || standbyByKid.has(st.to) || retiredByKid.has(st.to)) return fail("handover_to_mismatch");
  if (dnsNextKid !== null && dnsNextKid !== st.to) return fail("handover_dns_next_mismatch");
  if (dnsStandbyKid !== null && !standbyByKid.has(dnsStandbyKid)) return fail("handover_dns_standby_missing");

  const typ = st.purpose === "rotate" ? HANDOVER_ROTATE_TYP : HANDOVER_RECOVER_TYP;
  const payloadB64u = b64urlEncode(utf8Bytes(canonicalJson(st)));
  const needSlh = Boolean(activeSlh?.pub && activeSlh?.kid);
  const wantVotes = [st.purpose === "rotate" ? "old" : "standby", "new", "ed", ...(needSlh ? ["slh"] : [])];
  if (Object.keys(ho.votes).length !== wantVotes.length || wantVotes.some((k) => typeof ho.votes[k] !== "string")) {
    return fail("invalid_handover_votes");
  }

  const newRes = verifyPqCompactJws(activePq.pub, makePqProtectedHeaderB64u(typ, activePq.kid), payloadB64u, ho.votes.new, { mlDsa65Supported });
  if (!newRes.ok) return fail(newRes.error || "invalid_new_pq_vote", newRes.reason);

  const edClaims = await verifyCompactJws(activeEdKey, makeProtectedHeaderB64u(typ, activeEdKid), ho.votes.ed);
  if (!edClaims || ho.votes.ed.split(".")[1] !== payloadB64u) return fail("invalid_ed_vote");

  if (needSlh) {
    const slhRes = verifySlhCompactJws(activeSlh.pub, makeProtectedHeaderB64u(typ, activeSlh.kid, SLH_ALG), payloadB64u, ho.votes.slh, { expectedTyp: typ });
    if (!slhRes.ok) return fail(slhRes.error || "invalid_slh_vote", slhRes.reason);
  }

  let standbyKid = null;
  if (st.purpose === "rotate") {
    const retired = retiredByKid.get(st.from);
    if (!retired || retired.jwk.replaced_by !== st.to) return fail("missing_or_mismatched_retired_key");
    const oldRes = verifyPqCompactJws(retired.pub, makePqProtectedHeaderB64u(typ, st.from), payloadB64u, ho.votes.old, { mlDsa65Supported });
    if (!oldRes.ok) return fail(oldRes.error || "invalid_old_pq_vote", oldRes.reason);
  } else {
    if (dnsStandbyKid === null) return fail("recovery_requires_pinned_standby");
    const retired = retiredByKid.get(st.from);
    if (retired && retired.jwk.replaced_by !== st.to) return fail("mismatched_retired_key_for_recovery");
    const parts = ho.votes.standby.split(".");
    if (parts.length !== 3) return fail("malformed_standby_vote");
    let hdr;
    try {
      const rawHdr = b64urlDecode(parts[0]);
      if (!rawHdr) return fail("malformed_standby_vote");
      hdr = parseStrictJson(utf8Decode(rawHdr), 1024);
    } catch {
      return fail("malformed_standby_vote");
    }
    const skid = hdr?.kid;
    if (!kidShape(skid) || !standbyByKid.has(skid)) return fail("unknown_standby_key");
    if (skid !== dnsStandbyKid) return fail("standby_vote_dns_mismatch");
    const sRes = verifyPqCompactJws(standbyByKid.get(skid).pub, makePqProtectedHeaderB64u(typ, skid), payloadB64u, ho.votes.standby, { mlDsa65Supported });
    if (!sRes.ok) return fail(sRes.error || "invalid_standby_vote", sRes.reason);
    standbyKid = skid;
  }

  return {
    ok: true,
    purpose: st.purpose,
    from: st.from,
    to: st.to,
    sequence: st.sequence,
    not_after: st.not_after,
    // A statement stays a good one when its window ends. But it no longer speaks to anybody who goes by the old key. That the
    // window had begun when the manifest was signed is checked above.
    open: now <= st.not_after,
    standbyKid,
  };
}

/** True when this Node.js / OpenSSL build natively verifies FIPS-204 ML-DSA-65 signatures (Node >= 24.7 / OpenSSL 3.5+). */
export function isNativeMlDsa65Supported() {
  if (nativeMlDsa65Cached !== null) return nativeMlDsa65Cached;
  try {
    generateKeyPairSync("ml-dsa-65");
    nativeMlDsa65Cached = true;
  } catch {
    nativeMlDsa65Cached = false;
  }
  return nativeMlDsa65Cached;
}

export function utf8Bytes(str) {
  return TE.encode(str);
}

export function utf8Decode(bytes) {
  return TD.decode(bytes);
}

export function concatBytes(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function u32be(n) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n >>> 0, false);
  return out;
}

export function bytesToHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) return null;
  return new Uint8Array(Buffer.from(hex, "hex"));
}

export function b64Encode(bytes) {
  return Buffer.from(bytes).toString("base64");
}

export function b64Decode(str) {
  if (typeof str !== "string" || str.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(str)) return null;
  const out = new Uint8Array(Buffer.from(str, "base64"));
  return b64Encode(out) === str ? out : null;
}

export function b64urlEncode(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

export function b64urlDecode(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) return null;
  const out = new Uint8Array(Buffer.from(str, "base64url"));
  return b64urlEncode(out) === str ? out : null;
}

export function eqBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function sha256(...parts) {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

export function sha256Hex(...parts) {
  return bytesToHex(sha256(...parts));
}

export async function hkdfSha256(ikm, salt, info, byteLength) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, byteLength * 8);
  return new Uint8Array(bits);
}

/** RFC 8785 JCS canonical serialization. */
export function canonicalJson(value) {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("Non-finite number in JCS");
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  if (typeof value === "object") {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
  }
  throw new TypeError(`Unsupported JCS value type: ${typeof value}`);
}

export function ed25519JwkThumbprintFromRaw(rawPub32) {
  const x = b64urlEncode(rawPub32);
  return b64urlEncode(sha256(utf8Bytes(`{"crv":"Ed25519","kty":"OKP","x":${JSON.stringify(x)}}`)));
}

/** RFC 9964 section 6: AKP thumbprint over alg, kty, and pub in lexicographical order. */
export function pqJwkThumbprintFromRaw(rawPub1952) {
  const pub = b64urlEncode(rawPub1952);
  return b64urlEncode(sha256(utf8Bytes(`{"alg":"${PQ_ALG}","kty":"AKP","pub":${JSON.stringify(pub)}}`)));
}

export function pqPublicBytesFromJwk(jwk) {
  if (!jwk || typeof jwk !== "object" || jwk.kty !== "AKP" || jwk.alg !== PQ_ALG || typeof jwk.pub !== "string") {
    return null;
  }
  if ("priv" in jwk) return null;
  const pub = b64urlDecode(jwk.pub);
  if (!pub || pub.length !== PQ_PUBLIC_KEY_BYTES) return null;
  if (pqJwkThumbprintFromRaw(pub) !== jwk.kid) return null;
  return pub;
}

export function ed25519RawToSpkiPem(rawPub32) {
  if (!(rawPub32 instanceof Uint8Array) || rawPub32.length !== 32) {
    throw new TypeError("Ed25519 public key must be 32 bytes");
  }
  const der = concatBytes(ED25519_SPKI_PREFIX, rawPub32);
  return `-----BEGIN PUBLIC KEY-----\n${b64Encode(der)}\n-----END PUBLIC KEY-----\n`;
}

export function pqRawToSpkiPem(rawPub1952) {
  if (!(rawPub1952 instanceof Uint8Array) || rawPub1952.length !== PQ_PUBLIC_KEY_BYTES) {
    throw new TypeError("ML-DSA-65 public key must be 1952 bytes");
  }
  const b64 = b64Encode(concatBytes(PQ_SPKI_PREFIX, rawPub1952)).replace(/(.{64})/g, "$1\n");
  return `-----BEGIN PUBLIC KEY-----\n${b64}\n-----END PUBLIC KEY-----\n`;
}

export function importEd25519PublicJwk(jwk) {
  return crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x }, "Ed25519", false, ["verify"]);
}

export function makeProtectedHeaderB64u(typ, kid, alg = "Ed25519") {
  return b64urlEncode(utf8Bytes(canonicalJson({ alg, kid, typ })));
}

export function makePqProtectedHeaderB64u(typ, kid) {
  return makeProtectedHeaderB64u(typ, kid, PQ_ALG);
}

function readLe256(bytes, offset = 0) {
  let acc = 0n;
  for (let i = 0; i < 32; i++) acc |= BigInt(bytes[offset + i]) << BigInt(8 * i);
  return acc;
}

export function isValidCanonicalEd25519Sig(sig64) {
  if (!(sig64 instanceof Uint8Array) || sig64.length !== 64) return false;
  const yR = readLe256(sig64, 0) & ((1n << 255n) - 1n);
  if (yR >= ED25519_P) return false;
  return readLe256(sig64, 32) < ED25519_L;
}

export async function verifyCompactJws(publicKey, expectedHeaderB64u, token, { acceptLegacyEdDSA = false, kid = null, typ = null } = {}) {
  if (typeof token !== "string" || token.length > 4096) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [hdrB64u, payloadB64u, sigB64u] = parts;
  if (expectedHeaderB64u !== null) {
    if (hdrB64u !== expectedHeaderB64u) return null;
  } else {
    const hdrBytes = b64urlDecode(hdrB64u);
    if (!hdrBytes) return null;
    let hdr;
    try {
      hdr = parseStrictJson(utf8Decode(hdrBytes));
    } catch {
      return null;
    }
    const allowedAlgs = acceptLegacyEdDSA ? ["Ed25519", "EdDSA"] : ["Ed25519"];
    if (!hdr || !allowedAlgs.includes(hdr.alg) || (kid && hdr.kid !== kid) || (typ && hdr.typ !== typ)) return null;
  }
  const sigBytes = b64urlDecode(sigB64u);
  if (!sigBytes || !isValidCanonicalEd25519Sig(sigBytes)) return null;
  const ok = await crypto.subtle.verify("Ed25519", publicKey, sigBytes, utf8Bytes(`${hdrB64u}.${payloadB64u}`));
  if (!ok) return null;
  const payloadBytes = b64urlDecode(payloadB64u);
  if (!payloadBytes) return null;
  try {
    const parsed = parseStrictJson(utf8Decode(payloadBytes));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) && canonicalJson(parsed) === utf8Decode(payloadBytes) ? parsed : null;
  } catch {
    return null;
  }
}

export function isCompactJwsShape(token) {
  if (typeof token !== "string" || token.length === 0 || token.length > 32768) return false;
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  return parts.every((p) => p.length > 0 && b64urlDecode(p) !== null);
}

/**
 * Verify a pure ML-DSA-65 (FIPS 204 / RFC 9964) compact JWS.
 * Fails closed when the local Node.js / OpenSSL build cannot verify ML-DSA-65 mathematically.
 */
export function verifyPqCompactJws(
  rawPub1952,
  expectedHeaderB64u,
  expectedPayloadB64u,
  token,
  { mlDsa65Supported = isNativeMlDsa65Supported() } = {}
) {
  if (!(rawPub1952 instanceof Uint8Array) || rawPub1952.length !== PQ_PUBLIC_KEY_BYTES) {
    return { ok: false, verifiedMath: false, error: "invalid_pq_key" };
  }
  if (typeof token !== "string" || token.length > 8192) {
    return { ok: false, verifiedMath: false, error: "malformed_pq_jws" };
  }
  const parts = token.split(".");
  if (parts.length !== 3) return { ok: false, verifiedMath: false, error: "malformed_pq_jws" };
  const [h, p, s] = parts;
  if (h !== expectedHeaderB64u || p !== expectedPayloadB64u) {
    return { ok: false, verifiedMath: false, error: "header_or_payload_mismatch" };
  }
  const sig = b64urlDecode(s);
  if (!sig || sig.length !== PQ_SIGNATURE_BYTES) {
    return { ok: false, verifiedMath: false, error: "invalid_pq_sig_length" };
  }
  if (!mlDsa65Supported) {
    return {
      ok: false,
      verifiedMath: false,
      error: "ml_dsa_65_unavailable",
      reason: ML_DSA_65_UNAVAILABLE_REASON,
    };
  }
  try {
    const pubKey = createPublicKey(pqRawToSpkiPem(rawPub1952));
    const ok = nodeVerify(null, Buffer.from(`${h}.${p}`, "utf8"), pubKey, Buffer.from(sig));
    return { ok: Boolean(ok), verifiedMath: Boolean(ok), error: ok ? null : "invalid_pq_signature" };
  } catch {
    if (!isNativeMlDsa65Supported()) {
      return {
        ok: false,
        verifiedMath: false,
        error: "ml_dsa_65_unavailable",
        reason: ML_DSA_65_UNAVAILABLE_REASON,
      };
    }
    return { ok: false, verifiedMath: false, error: "pq_verify_error" };
  }
}

/**
 * Verify a hybrid Ed25519 + ML-DSA-65 signed JWS pair (`cf-sig-v3` or `cf-sig-v2`).
 */
export async function verifyHybridJws({
  typ,
  classical,
  pq,
  edKey,
  edKid,
  pqPubBytes,
  pqKid,
  requirePolicy = SIG_POLICY_V3,
  mlDsa65Supported = isNativeMlDsa65Supported(),
}) {
  const allowed = Array.isArray(requirePolicy) ? requirePolicy : [requirePolicy];
  const claims = await verifyCompactJws(edKey, makeProtectedHeaderB64u(typ, edKid), classical);
  if (!claims) return { ok: false, error: "invalid_classical_signature" };

  const sig = claims.sig;
  let policy = SIG_POLICY_V1;
  if (sig !== undefined) {
    if (
      !sig ||
      typeof sig !== "object" ||
      Array.isArray(sig) ||
      (sig.policy !== SIG_POLICY_V2 && sig.policy !== SIG_POLICY_V3) ||
      !Array.isArray(sig.kids) ||
      sig.kids.length !== 2 ||
      Object.keys(sig).length !== 2
    ) {
      return { ok: false, error: "unknown_policy" };
    }
    policy = sig.policy;
  }
  if (!allowed.includes(policy)) return { ok: false, error: "policy_not_met" };
  if (policy === SIG_POLICY_V1) return { ok: true, policy, claims, pqVerifiedMath: false };
  if (!pqPubBytes || !pqKid) return { ok: false, error: "pq_key_unavailable" };
  if (sig.kids[0] !== edKid || sig.kids[1] !== pqKid) return { ok: false, error: "key_mismatch" };
  if (typeof pq !== "string" || !pq) return { ok: false, error: "second_signature_required" };

  const payloadB64u = classical.split(".")[1];
  const pqRes = verifyPqCompactJws(pqPubBytes, makePqProtectedHeaderB64u(typ, pqKid), payloadB64u, pq, {
    mlDsa65Supported,
  });
  if (!pqRes.ok) {
    return {
      ok: false,
      error: pqRes.error || "invalid_second_signature",
      ...(pqRes.reason ? { reason: pqRes.reason } : {}),
    };
  }
  return { ok: true, policy, claims, pqVerifiedMath: pqRes.verifiedMath };
}

/* ============================================================================
 * RFC 6962 / RFC 9162 MERKLE TREES (BigInt-safe for > 2^32 trees like Rekor)
 * ============================================================================ */

export function merkleLeafHash(entryBytes) {
  return sha256(new Uint8Array([0x00]), entryBytes);
}

export function merkleNodeHash(left32, right32) {
  return sha256(new Uint8Array([0x01]), left32, right32);
}

function largestPowerOfTwoLessThan(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

export function merkleTreeHead(leafHashes) {
  if (leafHashes.length === 0) return sha256(new Uint8Array(0));
  if (leafHashes.length === 1) return leafHashes[0];
  const k = largestPowerOfTwoLessThan(leafHashes.length);
  return merkleNodeHash(merkleTreeHead(leafHashes.slice(0, k)), merkleTreeHead(leafHashes.slice(k)));
}

export function merkleAuditPath(index, leafHashes) {
  if (index < 0 || index >= leafHashes.length) throw new RangeError("leaf index out of bounds");
  if (leafHashes.length === 1) return [];
  const k = largestPowerOfTwoLessThan(leafHashes.length);
  if (index < k) return [...merkleAuditPath(index, leafHashes.slice(0, k)), merkleTreeHead(leafHashes.slice(k))];
  return [...merkleAuditPath(index - k, leafHashes.slice(k)), merkleTreeHead(leafHashes.slice(0, k))];
}

export function expectedAuditPathLength(idx, size) {
  if (!Number.isSafeInteger(idx) || !Number.isSafeInteger(size) || size < 1 || idx < 0 || idx >= size) return -1;
  let fn = BigInt(idx);
  let sn = BigInt(size) - 1n;
  let count = 0;
  while (sn > 0n) {
    if ((fn & 1n) !== 0n || fn === sn) {
      count++;
      if ((fn & 1n) === 0n) {
        while ((fn & 1n) === 0n && fn !== 0n) {
          fn >>= 1n;
          sn >>= 1n;
        }
      }
    } else {
      count++;
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  return count;
}

export function verifyMerkleInclusion(leafHash32, index, size, auditPath, expectedRoot32) {
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(size) || size < 1 || index < 0 || index >= size) return false;
  if (!Array.isArray(auditPath) || auditPath.length !== expectedAuditPathLength(index, size)) return false;
  let fn = BigInt(index);
  let sn = BigInt(size) - 1n;
  let r = leafHash32;
  for (const sibling of auditPath) {
    if (!(sibling instanceof Uint8Array) || sibling.length !== 32 || sn === 0n) return false;
    if ((fn & 1n) !== 0n || fn === sn) {
      r = merkleNodeHash(sibling, r);
      if ((fn & 1n) === 0n) {
        while ((fn & 1n) === 0n && fn !== 0n) {
          fn >>= 1n;
          sn >>= 1n;
        }
      }
    } else {
      r = merkleNodeHash(r, sibling);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  return sn === 0n && eqBytes(r, expectedRoot32);
}

export function verifyMerkleConsistency(first, second, proof, firstRoot32, secondRoot32) {
  if (!Number.isSafeInteger(first) || !Number.isSafeInteger(second) || first < 0 || first > second) return false;
  const is32 = (b) => b instanceof Uint8Array && b.length === 32;
  if (!Array.isArray(proof) || !proof.every(is32) || !is32(firstRoot32) || !is32(secondRoot32)) return false;
  if (first === second) return proof.length === 0 && eqBytes(firstRoot32, secondRoot32);
  if (first === 0) return proof.length === 0 && eqBytes(firstRoot32, sha256(new Uint8Array(0)));
  const firstBig = BigInt(first);
  let path = proof.slice();
  if ((firstBig & (firstBig - 1n)) === 0n) path = [firstRoot32, ...path];
  if (path.length === 0) return false;
  let fn = firstBig - 1n;
  let sn = BigInt(second) - 1n;
  while ((fn & 1n) !== 0n) {
    fn >>= 1n;
    sn >>= 1n;
  }
  let fr = path[0];
  let sr = path[0];
  for (let i = 1; i < path.length; i++) {
    const c = path[i];
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      fr = merkleNodeHash(c, fr);
      sr = merkleNodeHash(c, sr);
      if ((fn & 1n) === 0n) {
        while (fn !== 0n && (fn & 1n) === 0n) {
          fn >>= 1n;
          sn >>= 1n;
        }
      }
    } else {
      sr = merkleNodeHash(sr, c);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  return sn === 0n && eqBytes(fr, firstRoot32) && eqBytes(sr, secondRoot32);
}

/* ============================================================================
 * DSSE v1, COMPANION ML-DSA-65 PAE, AND SIGSTORE REKOR VERIFICATION
 * ============================================================================ */

export function dssePae(payloadType, payloadBytes) {
  const typeBytes = utf8Bytes(payloadType);
  return concatBytes(
    utf8Bytes(`DSSEv1 ${typeBytes.length} `),
    typeBytes,
    utf8Bytes(` ${payloadBytes.length} `),
    payloadBytes
  );
}

export async function verifyDsseEnvelope(publicKey, expectedPayloadType, envelope) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) return null;
  if (envelope.payloadType !== expectedPayloadType) return null;
  if (!Array.isArray(envelope.signatures) || envelope.signatures.length !== 1) return null;
  const sigEntry = envelope.signatures[0];
  if (!sigEntry || typeof sigEntry.sig !== "string") return null;
  const payloadBytes = b64Decode(envelope.payload);
  const sigBytes = b64Decode(sigEntry.sig);
  if (!payloadBytes || !sigBytes || !isValidCanonicalEd25519Sig(sigBytes)) return null;
  const ok = await crypto.subtle.verify("Ed25519", publicKey, sigBytes, dssePae(expectedPayloadType, payloadBytes));
  if (!ok) return null;
  try {
    const parsed = parseStrictJson(utf8Decode(payloadBytes));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) && canonicalJson(parsed) === utf8Decode(payloadBytes) ? parsed : null;
  } catch {
    return null;
  }
}

/** Verify a companion base64 ML-DSA-65 signature over a DSSE v1 envelope's exact PAE bytes. */
export function verifyDssePq(
  rawPub1952,
  expectedPayloadType,
  envelope,
  pqSigB64,
  { mlDsa65Supported = isNativeMlDsa65Supported() } = {}
) {
  if (!(rawPub1952 instanceof Uint8Array) || rawPub1952.length !== PQ_PUBLIC_KEY_BYTES) {
    return { ok: false, verifiedMath: false, error: "invalid_pq_key" };
  }
  if (!envelope || typeof envelope !== "object" || envelope.payloadType !== expectedPayloadType) {
    return { ok: false, verifiedMath: false, error: "invalid_dsse_envelope" };
  }
  if (typeof pqSigB64 !== "string" || !pqSigB64) {
    return { ok: false, verifiedMath: false, error: "missing_pq_signature" };
  }
  const payloadBytes = b64Decode(envelope.payload);
  const sig = b64Decode(pqSigB64);
  if (!payloadBytes || !sig || sig.length !== PQ_SIGNATURE_BYTES) {
    return { ok: false, verifiedMath: false, error: "invalid_pq_sig_length" };
  }
  if (!mlDsa65Supported) {
    return {
      ok: false,
      verifiedMath: false,
      error: "ml_dsa_65_unavailable",
      reason: ML_DSA_65_UNAVAILABLE_REASON,
    };
  }
  try {
    const pae = dssePae(expectedPayloadType, payloadBytes);
    const pubKey = createPublicKey(pqRawToSpkiPem(rawPub1952));
    const ok = nodeVerify(null, Buffer.from(pae), pubKey, Buffer.from(sig));
    return { ok: Boolean(ok), verifiedMath: Boolean(ok), error: ok ? null : "invalid_pq_signature" };
  } catch {
    if (!isNativeMlDsa65Supported()) {
      return {
        ok: false,
        verifiedMath: false,
        error: "ml_dsa_65_unavailable",
        reason: ML_DSA_65_UNAVAILABLE_REASON,
      };
    }
    return { ok: false, verifiedMath: false, error: "pq_verify_error" };
  }
}

export function verifyRekorEntry(
  entry,
  { expectedEnvelopeSha256, expectedPayloadSha256, expectedVerifierPemB64 = null, rekorPublicKeyPem = REKOR_PUBLIC_KEY_PEM }
) {
  if (!entry || typeof entry !== "object" || typeof entry.body !== "string") {
    throw new Error("Malformed Rekor entry");
  }
  const pubKey = createPublicKey(rekorPublicKeyPem);
  const spkiDer = pubKey.export({ type: "spki", format: "der" });
  const keyDigest = createHash("sha256").update(spkiDer).digest();
  const expectedLogId = keyDigest.toString("hex");
  const expectedKeyHint = keyDigest.subarray(0, 4);

  if (entry.logID !== expectedLogId) {
    throw new Error(`Rekor logID mismatch: ${entry.logID} !== ${expectedLogId}`);
  }
  if (!Number.isSafeInteger(entry.logIndex) || !Number.isSafeInteger(entry.integratedTime)) {
    throw new Error("Rekor entry missing logIndex or integratedTime");
  }

  const bodyBytes = b64Decode(entry.body);
  if (!bodyBytes) throw new Error("Rekor entry body is not canonical base64");
  const decoded = parseStrictJson(utf8Decode(bodyBytes));
  if (decoded?.kind !== "dsse" || decoded?.apiVersion !== "0.0.1") {
    throw new Error(`Unexpected Rekor entry kind: ${decoded?.kind}@${decoded?.apiVersion}`);
  }
  if (
    decoded?.spec?.envelopeHash?.algorithm !== "sha256" ||
    decoded?.spec?.payloadHash?.algorithm !== "sha256" ||
    decoded?.spec?.envelopeHash?.value !== expectedEnvelopeSha256 ||
    decoded?.spec?.payloadHash?.value !== expectedPayloadSha256
  ) {
    throw new Error("Rekor entry digests do not match expected DSSE envelope/payload hashes");
  }
  if (expectedVerifierPemB64) {
    const sigs = Array.isArray(decoded?.spec?.signatures) ? decoded.spec.signatures : [];
    if (!sigs.some((s) => s && s.verifier === expectedVerifierPemB64)) {
      throw new Error("Rekor DSSE entry verifier PEM does not match expected site public key");
    }
  }

  // 1. Verify Signed Entry Timestamp (SET).
  const setSig = b64Decode(entry.verification?.signedEntryTimestamp || "");
  if (!setSig) throw new Error("Rekor entry missing valid signedEntryTimestamp");
  const setPayload = utf8Bytes(
    canonicalJson({
      body: entry.body,
      integratedTime: entry.integratedTime,
      logID: entry.logID,
      logIndex: entry.logIndex,
    })
  );
  if (!nodeVerify("sha256", setPayload, pubKey, Buffer.from(setSig))) {
    throw new Error("Rekor SET signature verification failed");
  }

  // 2. Verify Signed Checkpoint note.
  const proof = entry.verification?.inclusionProof;
  if (
    !proof ||
    typeof proof.rootHash !== "string" ||
    !/^[0-9a-f]{64}$/.test(proof.rootHash) ||
    !Number.isSafeInteger(proof.treeSize) ||
    !Number.isSafeInteger(proof.logIndex) ||
    proof.logIndex < 0 ||
    proof.logIndex >= proof.treeSize ||
    proof.logIndex > entry.logIndex ||
    !Array.isArray(proof.hashes) ||
    typeof proof.checkpoint !== "string"
  ) {
    throw new Error("Rekor entry missing valid inclusionProof");
  }
  const sepIdx = proof.checkpoint.indexOf("\n\n");
  if (sepIdx <= 0) throw new Error("Rekor checkpoint malformed");
  const noteBody = proof.checkpoint.slice(0, sepIdx);
  const sigSection = proof.checkpoint.slice(sepIdx + 2);
  const lines = noteBody.split("\n");
  if (lines.length < 3 || !lines[0].startsWith("rekor.sigstore.dev - ") || !/^[1-9][0-9]*$/.test(lines[1])) {
    throw new Error("Rekor checkpoint header malformed");
  }
  const cpSize = Number(lines[1]);
  const cpRoot = b64Decode(lines[2]);
  if (!cpRoot || cpRoot.length !== 32 || cpSize !== proof.treeSize || bytesToHex(cpRoot) !== proof.rootHash) {
    throw new Error("Rekor checkpoint disagrees with inclusionProof");
  }
  let cpSigOk = false;
  for (const sigLine of sigSection.split("\n").map((s) => s.trim()).filter(Boolean)) {
    const m = /^— \S+ ([A-Za-z0-9+/]+=*)$/.exec(sigLine);
    if (!m) continue;
    const raw = b64Decode(m[1]);
    if (
      raw &&
      raw.length > 4 &&
      Buffer.from(raw.subarray(0, 4)).equals(expectedKeyHint) &&
      nodeVerify("sha256", utf8Bytes(`${noteBody}\n`), pubKey, Buffer.from(raw.subarray(4)))
    ) {
      cpSigOk = true;
      break;
    }
  }
  if (!cpSigOk) throw new Error("Rekor checkpoint signature verification failed");

  // 3. Verify RFC 9162 Merkle inclusion proof.
  const leafHash = merkleLeafHash(bodyBytes);
  const siblings = proof.hashes.map((h) => (typeof h === "string" ? hexToBytes(h) : null));
  if (siblings.some((b) => !b || b.length !== 32)) throw new Error("Malformed Rekor sibling hash");
  if (!verifyMerkleInclusion(leafHash, proof.logIndex, proof.treeSize, siblings, hexToBytes(proof.rootHash))) {
    throw new Error("Rekor Merkle inclusion proof verification failed");
  }

  return {
    logIndex: entry.logIndex,
    proofLogIndex: proof.logIndex,
    integratedTime: entry.integratedTime,
    treeSize: proof.treeSize,
    rootHash: proof.rootHash,
  };
}
