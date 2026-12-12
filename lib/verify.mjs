/**
 * Independent end-to-end verifier for candlefish.ai (or any compatible host):
 * 1. DNSSEC TXT _candlefish-keys.<host> (v=cf1, v=cf2-pq, v=cf2-roles) vs JWKS, DID, and facts.json
 * 2. Offline dual-signed RFC 6962 Merkle manifest (/manifest.json) + STH history + all leaf bytes & proofs
 * 3. Dedicated assets-role dual-signed page asset statement (/assets.json) + served assets
 * 4. Independent Sigstore Rekor transparency anchors (/anchor.json DSSE + ML-DSA-65 PAE + live Rekor proof)
 * 5. Public append-only Sounding/Descent log (/soundings.json dual-signed under dedicated log keys + proofs)
 * 6. Stateless presentation_challenge fresh server nonce + Cryptographic Inventory #3 + Sounding v2 vector
 */

import { resolveTxt } from "node:dns/promises";
import {
  b64Decode,
  b64Encode,
  b64urlDecode,
  bytesToHex,
  canonicalJson,
  ed25519JwkThumbprintFromRaw,
  ed25519RawToSpkiPem,
  hexToBytes,
  importEd25519PublicJwk,
  isNativeMlDsa65Supported,
  LOG_ANCHOR_PAYLOAD_TYPE,
  makeProtectedHeaderB64u,
  MANIFEST_ANCHOR_PAYLOAD_TYPE,
  merkleAuditPath,
  merkleLeafHash,
  merkleTreeHead,
  pqPublicBytesFromJwk,
  sha256,
  sha256Hex,
  SIG_POLICY_V3,
  utf8Bytes,
  verifyCompactJws,
  verifyDsseEnvelope,
  verifyDssePq,
  verifyHybridJws,
  verifyMerkleConsistency,
  verifyMerkleInclusion,
  verifyRekorEntry,
} from "./crypto.mjs";
import {
  countLeadingZeroBits,
  decodeMorseTimeline,
  deriveSoundingKey,
  DOMAIN_POP,
  DOMAIN_POW,
  lifeDigest,
  parseDecipheredInstruction,
  recoverStreamWithKnownPrefix,
} from "./sounding.mjs";

const REKOR_ORIGIN = "https://rekor.sigstore.dev";
const TIMEOUT_MS = 15_000;
const RANGE_PROBE_BYTES = 4096;

export async function fetchJson(url, init = {}, fetchImpl = globalThis.fetch) {
  const res = await fetchImpl(url, { ...init, signal: init.signal ?? AbortSignal.timeout(TIMEOUT_MS) });
  const text = await res.text();
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}: ${text.slice(0, 200)}`);
  return { status: res.status, headers: res.headers, json: JSON.parse(text), text };
}

export async function fetchBytes(url, init = {}, fetchImpl = globalThis.fetch) {
  const res = await fetchImpl(url, { ...init, signal: init.signal ?? AbortSignal.timeout(TIMEOUT_MS) });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
  return { status: res.status, headers: res.headers, bytes: new Uint8Array(await res.arrayBuffer()) };
}

let rpcSeq = 0;

export async function callMcp(origin, method, params = {}, fetchImpl = globalThis.fetch) {
  const headers = {
    "Content-Type": "application/json",
    "MCP-Protocol-Version": "2026-07-28",
    "Mcp-Method": method,
  };
  if (method === "tools/call" || method === "prompts/get") headers["Mcp-Name"] = params.name;
  if (method === "resources/read") headers["Mcp-Name"] = params.uri;
  const { json } = await fetchJson(
    `${origin}/mcp`,
    {
      method: "POST",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: ++rpcSeq,
        method,
        params: {
          ...params,
          _meta: {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
          },
        },
      }),
    },
    fetchImpl
  );
  if (json.error) throw new Error(`MCP ${method} error ${json.error.code}: ${json.error.message}`);
  return json.result;
}

/** Parse all Candlefish DNS TXT pin records (`v=cf1`, `v=cf2-pq`, `v=cf2-roles`). */
export function parseDnsPins(txtRecords) {
  const out = { cf1: null, cf2Pq: null, cf2Roles: null };
  for (const parts of txtRecords || []) {
    const joined = (Array.isArray(parts) ? parts.join("") : String(parts)).trim();
    const m1 = /^v=cf1;\s*manifest=([A-Za-z0-9_-]{43});\s*online=([A-Za-z0-9_-]{43})$/.exec(joined);
    if (m1) {
      out.cf1 = { manifest: m1[1], online: m1[2], raw: joined };
      continue;
    }
    const mPq =
      /^v=cf2-pq;\s*manifest_pq=([A-Za-z0-9_-]{43});\s*online_pq=([A-Za-z0-9_-]{43});\s*log_pq=([A-Za-z0-9_-]{43});\s*assets_pq=([A-Za-z0-9_-]{43})$/.exec(
        joined
      );
    if (mPq) {
      out.cf2Pq = {
        manifest_pq: mPq[1],
        online_pq: mPq[2],
        log_pq: mPq[3],
        assets_pq: mPq[4],
        raw: joined,
      };
      continue;
    }
    const mRoles =
      /^v=cf2-roles;\s*log=([A-Za-z0-9_-]{43});\s*assets=([A-Za-z0-9_-]{43});\s*challenge=([A-Za-z0-9_-]{43})$/.exec(
        joined
      );
    if (mRoles) {
      out.cf2Roles = { log: mRoles[1], assets: mRoles[2], challenge: mRoles[3], raw: joined };
    }
  }
  return out;
}

/** Backwards-compatible v=cf1 parser. */
export function parseDnsPin(txtRecords) {
  return parseDnsPins(txtRecords).cf1;
}

export async function verifySite(
  rawOrigin = "https://candlefish.ai",
  { skipDns = false, skipRekor = false, fullAssets = false, fetchImpl = globalThis.fetch, dnsResolveTxt = resolveTxt } = {}
) {
  const origin = rawOrigin.replace(/\/+$/, "");
  const host = new URL(origin).hostname;
  const did = `did:web:${host}`;
  const checks = [];
  const record = (name, ok, detail = "") => {
    checks.push({ name, ok: Boolean(ok), detail });
    return Boolean(ok);
  };
  const pqModeTag = isNativeMlDsa65Supported() ? "ML-DSA-65 native FIPS 204" : "ML-DSA-65 structural (upgrade to Node >=24.7 for native math)";

  // 1. Keys: JWKS, DID, key roles from facts.json, and DNS TXT _candlefish-keys.<host>.
  const [{ json: jwks }, { json: didDoc }, { json: facts }] = await Promise.all([
    fetchJson(`${origin}/.well-known/jwks.json`, {}, fetchImpl),
    fetchJson(`${origin}/.well-known/did.json`, {}, fetchImpl),
    fetchJson(`${origin}/facts.json`, {}, fetchImpl),
  ]);

  const v3 = jwks?.sig_policy?.current === SIG_POLICY_V3;
  const roleMap = new Map();
  const pqRoleMap = new Map();
  for (const row of facts?.verification?.keys || []) {
    if (!row || typeof row.role !== "string" || typeof row.kid !== "string") continue;
    if (row.alg === "ML-DSA-65" || row.role.endsWith("_pq")) {
      pqRoleMap.set(row.role.replace(/_pq$/, ""), row.kid);
    } else {
      roleMap.set(row.role, row.kid);
    }
  }
  if (v3 && Array.isArray(jwks.pq_keys) && jwks.pq_keys.length === 4 && pqRoleMap.size === 0) {
    ["manifest", "online", "log", "assets"].forEach((r, i) => pqRoleMap.set(r, jwks.pq_keys[i]?.kid));
  }

  const jwkByKid = new Map();
  let thumbprintsOk = Array.isArray(jwks.keys) && jwks.keys.length >= (v3 ? 5 : 2);
  for (const jwk of jwks.keys || []) {
    const raw = b64urlDecode(jwk.x);
    const computedKid = raw && raw.length === 32 ? ed25519JwkThumbprintFromRaw(raw) : null;
    if (!computedKid || computedKid !== jwk.kid) thumbprintsOk = false;
    else jwkByKid.set(jwk.kid, jwk);
  }

  const pqByKid = new Map();
  let pqThumbprintsOk = !v3 || (Array.isArray(jwks.pq_keys) && jwks.pq_keys.length === 4);
  for (const pqJwk of Array.isArray(jwks.pq_keys) ? jwks.pq_keys : []) {
    const raw = pqPublicBytesFromJwk(pqJwk);
    if (!raw) pqThumbprintsOk = false;
    else pqByKid.set(pqJwk.kid, { jwk: pqJwk, pub: raw, kid: pqJwk.kid });
  }

  const manifestJwk = jwkByKid.get(roleMap.get("manifest"));
  const onlineJwk = jwkByKid.get(roleMap.get("online"));
  const logJwk = v3 ? jwkByKid.get(roleMap.get("log")) : onlineJwk;
  const assetsJwk = v3 ? jwkByKid.get(roleMap.get("assets")) : onlineJwk;
  const challengeJwk = v3 ? jwkByKid.get(roleMap.get("challenge")) : onlineJwk;

  const manifestPq = pqByKid.get(pqRoleMap.get("manifest")) || null;
  const onlinePq = pqByKid.get(pqRoleMap.get("online")) || null;
  const logPq = pqByKid.get(pqRoleMap.get("log")) || null;
  const assetsPq = pqByKid.get(pqRoleMap.get("assets")) || null;

  const allEdDistinct = v3
    ? new Set([manifestJwk?.kid, onlineJwk?.kid, logJwk?.kid, assetsJwk?.kid, challengeJwk?.kid].filter(Boolean)).size === 5
    : Boolean(manifestJwk && onlineJwk && manifestJwk.kid !== onlineJwk.kid);
  const allPqDistinct =
    !v3 || new Set([manifestPq?.kid, onlinePq?.kid, logPq?.kid, assetsPq?.kid].filter(Boolean)).size === 4;
  const zeroGraceOk =
    !v3 || (jwks?.sig_policy?.grace === undefined && jwks?.sig_policy?.pre_cutover_grace === undefined);

  record(
    v3
      ? "JWKS RFC 7638 + RFC 9964 thumbprints, 5-role separation, 4 ML-DSA-65 keys, and zero-grace cf-sig-v3"
      : "JWKS RFC 7638 thumbprints and key roles",
    thumbprintsOk && pqThumbprintsOk && allEdDistinct && allPqDistinct && zeroGraceOk,
    v3
      ? `5 Ed25519 + 4 ML-DSA-65 (${pqModeTag})`
      : manifestJwk && onlineJwk
        ? `manifest=${manifestJwk.kid.slice(0, 12)}... online=${onlineJwk.kid.slice(0, 12)}...`
        : "missing keys"
  );

  const didMethodsByKid = new Map(
    (didDoc.verificationMethod || [])
      .filter((vm) => vm && vm.controller === did && vm.publicKeyJwk && typeof vm.publicKeyJwk.kid === "string")
      .map((vm) => [vm.publicKeyJwk.kid, vm.publicKeyJwk])
  );
  const didMatchesJwk = (expected) => {
    const got = expected ? didMethodsByKid.get(expected.kid) : null;
    return Boolean(
      got &&
        got.kty === "OKP" &&
        got.crv === "Ed25519" &&
        got.x === expected.x &&
        got.kid === expected.kid
    );
  };
  const requiredEdJwks = v3 ? [manifestJwk, onlineJwk, logJwk, assetsJwk, challengeJwk] : [manifestJwk, onlineJwk];
  record(
    "DID document agrees with JWKS (kid and Ed25519 x key material)",
    didDoc.id === did && requiredEdJwks.every(didMatchesJwk),
    didDoc.id
  );

  if (!skipDns) {
    let pins = null;
    try {
      const txt = await dnsResolveTxt(`_candlefish-keys.${host}`);
      pins = parseDnsPins(txt);
    } catch (err) {
      record("DNS TXT _candlefish-keys pins", false, err.message);
    }
    if (pins !== null) {
      const cf1Ok = Boolean(
        pins.cf1 && manifestJwk && onlineJwk && pins.cf1.manifest === manifestJwk.kid && pins.cf1.online === onlineJwk.kid
      );
      record(
        "DNS TXT _candlefish-keys pin (v=cf1)",
        cf1Ok,
        pins.cf1 ? `manifest=${pins.cf1.manifest.slice(0, 12)}... online=${pins.cf1.online.slice(0, 12)}...` : "no v=cf1 TXT record"
      );
      if (v3) {
        const cf2PqOk = Boolean(
          pins.cf2Pq &&
            manifestPq &&
            onlinePq &&
            logPq &&
            assetsPq &&
            pins.cf2Pq.manifest_pq === manifestPq.kid &&
            pins.cf2Pq.online_pq === onlinePq.kid &&
            pins.cf2Pq.log_pq === logPq.kid &&
            pins.cf2Pq.assets_pq === assetsPq.kid
        );
        const cf2RolesOk = Boolean(
          pins.cf2Roles &&
            logJwk &&
            assetsJwk &&
            challengeJwk &&
            pins.cf2Roles.log === logJwk.kid &&
            pins.cf2Roles.assets === assetsJwk.kid &&
            pins.cf2Roles.challenge === challengeJwk.kid
        );
        record(
          "DNS TXT _candlefish-keys post-quantum pins (v=cf2-pq) and separated role pins (v=cf2-roles)",
          cf2PqOk && cf2RolesOk,
          cf2PqOk && cf2RolesOk
            ? `manifest_pq=${pins.cf2Pq.manifest_pq.slice(0, 12)}... log=${pins.cf2Roles.log.slice(0, 12)}...`
            : `cf2-pq=${Boolean(pins.cf2Pq)} cf2-roles=${Boolean(pins.cf2Roles)}`
        );
      }
    }
  }

  if (!manifestJwk || !onlineJwk || !logJwk || !assetsJwk || !challengeJwk) {
    return { ok: false, origin, checks };
  }

  const [manifestKey, onlineKey, logKey, assetsKey, challengeKey] = await Promise.all([
    importEd25519PublicJwk(manifestJwk),
    importEd25519PublicJwk(onlineJwk),
    importEd25519PublicJwk(logJwk),
    importEd25519PublicJwk(assetsJwk),
    importEd25519PublicJwk(challengeJwk),
  ]);

  // 2. Offline Merkle manifest, STH (+ sth_pq under cf-sig-v3), history chain, live document digests, and RFC 9162 proofs.
  const { json: manifest } = await fetchJson(`${origin}/manifest.json`, {}, fetchImpl);
  let sth = null;
  let sthPqOk = true;
  if (v3) {
    const hyb = await verifyHybridJws({
      typ: "cf-sth+jwt",
      classical: manifest.sth,
      pq: manifest.sth_pq,
      edKey: manifestKey,
      edKid: manifestJwk.kid,
      pqPubBytes: manifestPq?.pub,
      pqKid: manifestPq?.kid,
      requirePolicy: SIG_POLICY_V3,
    });
    sth = hyb.ok ? hyb.claims : null;
    sthPqOk = hyb.ok;
  } else {
    sth = await verifyCompactJws(manifestKey, makeProtectedHeaderB64u("cf-sth+jwt", manifestJwk.kid), manifest.sth);
  }
  const sthWrongKey = await verifyCompactJws(onlineKey, makeProtectedHeaderB64u("cf-sth+jwt", onlineJwk.kid), manifest.sth);
  record(
    v3
      ? "Manifest STH verifies under offline manifest Ed25519 + ML-DSA-65 keys only (cf-sig-v3)"
      : "Manifest STH verifies under offline manifest key only",
    Boolean(sth && sthPqOk && !sthWrongKey && sth.iss === did && sth.root === manifest.root && sth.size === manifest.size),
    `size=${manifest.size} root=${manifest.root?.slice(0, 16)}...`
  );

  let historyOk = Array.isArray(manifest.history);
  let prevIat = 0;
  for (const oldSth of manifest.history || []) {
    const claims = await verifyCompactJws(manifestKey, null, oldSth, {
      acceptLegacyEdDSA: true,
      kid: manifestJwk.kid,
      typ: "cf-sth+jwt",
    });
    if (!claims || claims.iss !== did || claims.iat < prevIat || (sth && claims.iat > sth.iat)) {
      historyOk = false;
      break;
    }
    prevIat = claims.iat;
  }
  record("Manifest STH history chain", historyOk, `${(manifest.history || []).length} prior heads`);

  const leafHashes = [];
  const docBytesByIndex = new Map();
  let docsMatched = 0;
  let pathsSorted = Array.isArray(manifest.entries) && manifest.entries.length === manifest.size;
  let prevPathBytes = null;
  for (let i = 0; i < (manifest.entries || []).length; i++) {
    const entry = manifest.entries[i];
    const pathBytes = utf8Bytes(String(entry.path || ""));
    if (prevPathBytes) {
      let cmp = 0;
      const n = Math.min(prevPathBytes.length, pathBytes.length);
      for (let b = 0; b < n; b++) {
        if (prevPathBytes[b] !== pathBytes[b]) {
          cmp = prevPathBytes[b] - pathBytes[b];
          break;
        }
      }
      if (cmp === 0) cmp = prevPathBytes.length - pathBytes.length;
      if (cmp >= 0) pathsSorted = false;
    }
    prevPathBytes = pathBytes;
    const { bytes, headers } = await fetchBytes(`${origin}${entry.path}`, {}, fetchImpl);
    const digestBytes = sha256(bytes);
    const digest = bytesToHex(digestBytes);
    const etag = (headers.get("etag") || "").replace(/^W\//, "");
    const expectedReprDigest = `sha-256=:${b64Encode(digestBytes)}:`;
    const reprDigest = (headers.get("repr-digest") || "").trim();
    const contentType = (headers.get("content-type") || "").trim();
    if (
      digest === entry.sha256 &&
      bytes.length === entry.len &&
      etag === `"${entry.sha256}"` &&
      reprDigest === expectedReprDigest &&
      contentType === entry.type
    ) {
      docsMatched++;
    }
    docBytesByIndex.set(i, bytes);
    leafHashes.push(merkleLeafHash(utf8Bytes(canonicalJson(entry))));
  }
  const rebuiltRoot = bytesToHex(merkleTreeHead(leafHashes));
  record(
    "All manifest documents match byte length, SHA-256, ETag, Repr-Digest, Content-Type, order, and Merkle root",
    pathsSorted && docsMatched === (manifest.entries || []).length && rebuiltRoot === manifest.root,
    `${docsMatched}/${(manifest.entries || []).length} root=${rebuiltRoot.slice(0, 16)}...`
  );

  const rootBytes = hexToBytes(manifest.root);
  let allLocalProofsOk = leafHashes.length === manifest.size;
  for (let i = 0; i < leafHashes.length; i++) {
    const path = merkleAuditPath(i, leafHashes);
    if (!verifyMerkleInclusion(leafHashes[i], i, leafHashes.length, path, rootBytes)) {
      allLocalProofsOk = false;
      break;
    }
  }
  const mcpProofRes = await callMcp(origin, "tools/call", { name: "manifest_proof", arguments: { path: "/facts.json" } }, fetchImpl);
  const mcpProof = mcpProofRes?.structuredContent;
  const mcpProofOk =
    Boolean(mcpProof?.ok) &&
    verifyMerkleInclusion(
      leafHashes[mcpProof.index],
      mcpProof.index,
      mcpProof.size,
      (mcpProof.audit_path || []).map(hexToBytes),
      rootBytes
    );
  record("RFC 9162 inclusion proofs (all leaves + MCP manifest_proof)", allLocalProofsOk && mcpProofOk, `${leafHashes.length} leaves`);

  // 3. Page assets statement (/assets.json), dual-signed under dedicated assets role on cf-sig-v3.
  const { json: assets } = await fetchJson(`${origin}/assets.json`, {}, fetchImpl);
  let assetClaims = null;
  let assetCrossRoleRejected = true;
  if (v3) {
    const hyb = await verifyHybridJws({
      typ: "cf-assets+jwt",
      classical: assets.statement,
      pq: assets.statement_pq,
      edKey: assetsKey,
      edKid: assetsJwk.kid,
      pqPubBytes: assetsPq?.pub,
      pqKid: assetsPq?.kid,
      requirePolicy: SIG_POLICY_V3,
    });
    assetClaims = hyb.ok ? hyb.claims : null;
    assetCrossRoleRejected =
      (await verifyCompactJws(onlineKey, makeProtectedHeaderB64u("cf-assets+jwt", onlineJwk.kid), assets.statement)) === null;
  } else {
    assetClaims = await verifyCompactJws(assetsKey, makeProtectedHeaderB64u("cf-assets+jwt", assetsJwk.kid), assets.statement);
  }
  const recomputedAssetsDigest = sha256Hex(utf8Bytes(canonicalJson(assets.entries || [])));

  const assetEntries = Array.isArray(assets.entries) ? assets.entries : [];
  let assetBytesOk = 0;
  let fullHashed = 0;
  let rangeChecked = 0;
  const queue = assetEntries.slice();
  const verifyAssetOne = async (entry) => {
    const isMediaSeg = !fullAssets && typeof entry.path === "string" && entry.path.endsWith(".m4s") && entry.len > 0;
    if (isMediaSeg) {
      const end = Math.min(RANGE_PROBE_BYTES - 1, entry.len - 1);
      const res = await fetchImpl(`${origin}${entry.path}`, {
        headers: { Range: `bytes=0-${end}` },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (res.status !== 206) return null;
      const etag = (res.headers.get("etag") || "").replace(/^W\//, "");
      const contentRange = res.headers.get("content-range") || "";
      const bytes = new Uint8Array(await res.arrayBuffer());
      if (etag === `"${entry.sha256}"` && contentRange === `bytes 0-${end}/${entry.len}` && bytes.length === end + 1) {
        return "range";
      }
      return null;
    }
    const { bytes } = await fetchBytes(`${origin}${entry.path}`, {}, fetchImpl);
    return sha256Hex(bytes) === entry.sha256 && bytes.length === entry.len ? "full" : null;
  };
  const workers = Array.from({ length: Math.min(16, Math.max(1, queue.length)) }, async () => {
    while (queue.length) {
      const entry = queue.shift();
      try {
        const res = await verifyAssetOne(entry);
        if (res === "full") {
          assetBytesOk++;
          fullHashed++;
        } else if (res === "range") {
          assetBytesOk++;
          rangeChecked++;
        }
      } catch {}
    }
  });
  await Promise.all(workers);

  record(
    v3
      ? "Page asset statement (/assets.json) verifies under dedicated assets Ed25519 + ML-DSA-65 keys"
      : "Page asset statement (/assets.json) and live asset digests",
    Boolean(
      assetClaims &&
        assetCrossRoleRejected &&
        assetClaims.iss === did &&
        assetClaims.digest === assets.digest &&
        recomputedAssetsDigest === assets.digest &&
        assetBytesOk === assetEntries.length
    ),
    `${assetBytesOk}/${assetEntries.length} assets (${fullHashed} full SHA-256${rangeChecked ? `, ${rangeChecked} ranged .m4s` : ""})`
  );

  // 4. Transparency anchor (/anchor.json) + companion ML-DSA-65 PAE signatures + live Sigstore Rekor proof.
  const { json: anchor } = await fetchJson(`${origin}/anchor.json`, {}, fetchImpl);
  const mBlock = anchor.manifest_anchor;
  const mDsse = await verifyDsseEnvelope(manifestKey, MANIFEST_ANCHOR_PAYLOAD_TYPE, mBlock?.envelope);
  const mDsseWrongKey = await verifyDsseEnvelope(onlineKey, MANIFEST_ANCHOR_PAYLOAD_TYPE, mBlock?.envelope);
  const expectedManifestPemB64 = b64Encode(utf8Bytes(ed25519RawToSpkiPem(b64urlDecode(manifestJwk.x))));
  const mPqOk =
    !v3 ||
    Boolean(
      manifestPq &&
        mBlock?.pq_signature?.kid === manifestPq.kid &&
        verifyDssePq(manifestPq.pub, MANIFEST_ANCHOR_PAYLOAD_TYPE, mBlock.envelope, mBlock.pq_signature.sig).ok
    );
  const mBlockOk = Boolean(
    mDsse &&
      !mDsseWrongKey &&
      mPqOk &&
      mDsse.iss === did &&
      mDsse.root === manifest.root &&
      mDsse.size === manifest.size &&
      mDsse.sth_sha256 === sha256Hex(utf8Bytes(manifest.sth)) &&
      mBlock.verifier_pem_b64 === expectedManifestPemB64 &&
      mBlock.envelope_sha256 === sha256Hex(utf8Bytes(canonicalJson(mBlock.envelope))) &&
      mBlock.payload_sha256 === sha256Hex(b64Decode(mBlock.envelope.payload))
  );
  record(
    v3
      ? "/anchor.json manifest DSSE verifies under offline manifest Ed25519 + ML-DSA-65 keys"
      : "/anchor.json manifest DSSE verifies under offline manifest key",
    mBlockOk,
    mBlock?.envelope_sha256?.slice(0, 16) + "..."
  );

  if (!skipRekor && mBlockOk) {
    try {
      const { json: uuids } = await fetchJson(
        `${REKOR_ORIGIN}/api/v1/index/retrieve`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({ hash: `sha256:${mBlock.envelope_sha256}` }),
        },
        fetchImpl
      );
      if (!Array.isArray(uuids) || uuids.length === 0) {
        record("Sigstore Rekor manifest inclusion proof", false, "no Rekor entry found for manifest envelope hash");
      } else {
        const { json: entryMap } = await fetchJson(
          `${REKOR_ORIGIN}/api/v1/log/entries/${uuids[0]}`,
          { headers: { Accept: "application/json" } },
          fetchImpl
        );
        const [, entry] = Object.entries(entryMap)[0] || [];
        const verifiedRekor = verifyRekorEntry(entry, {
          expectedEnvelopeSha256: mBlock.envelope_sha256,
          expectedPayloadSha256: mBlock.payload_sha256,
          expectedVerifierPemB64: mBlock.verifier_pem_b64,
        });
        record(
          "Sigstore Rekor manifest SET, checkpoint, and RFC 9162 inclusion proof",
          true,
          `logIndex=${verifiedRekor.logIndex} treeSize=${verifiedRekor.treeSize}`
        );
      }
    } catch (err) {
      record("Sigstore Rekor manifest inclusion proof", false, err.message);
    }
  }

  // 5. Public append-only Sounding/Descent log (/soundings.json), sounding_log_anchor DSSE, inclusion, and consistency proofs.
  const { json: log } = await fetchJson(`${origin}/soundings.json`, {}, fetchImpl);
  let logCp = null;
  let logCrossRoleRejected = true;
  if (v3) {
    const hyb = await verifyHybridJws({
      typ: "cf-log+jwt",
      classical: log.checkpoint,
      pq: log.checkpoint_pq,
      edKey: logKey,
      edKid: logJwk.kid,
      pqPubBytes: logPq?.pub,
      pqKid: logPq?.kid,
      requirePolicy: SIG_POLICY_V3,
    });
    logCp = hyb.ok ? hyb.claims : null;
    logCrossRoleRejected =
      (await verifyCompactJws(onlineKey, makeProtectedHeaderB64u("cf-log+jwt", onlineJwk.kid), log.checkpoint)) === null;
  } else {
    logCp = await verifyCompactJws(logKey, makeProtectedHeaderB64u("cf-log+jwt", logJwk.kid), log.checkpoint);
  }
  let logProofOk = Boolean(logCp && logCrossRoleRejected && logCp.iss === did && logCp.size === log.size && logCp.root === log.root);
  let consistencyDetail = `size=${log.size}`;
  if (logProofOk && log.size > 0) {
    const sinceSize = log.size >= 2 ? Math.floor(log.size / 2) : 0;
    const [proofRes, headRes, prefixEntriesRes] = await Promise.all([
      callMcp(origin, "tools/call", { name: "soundings_proof", arguments: { index: log.size - 1, size: log.size } }, fetchImpl).then((r) => r?.structuredContent),
      callMcp(origin, "tools/call", { name: "soundings_head", arguments: { since_size: sinceSize } }, fetchImpl).then((r) => r?.structuredContent),
      sinceSize > 0
        ? callMcp(origin, "tools/call", { name: "soundings_entries", arguments: { start: 0, count: Math.min(sinceSize, 50) } }, fetchImpl).then((r) => r?.structuredContent)
        : Promise.resolve(null),
    ]);
    const leaf = proofRes?.ok ? merkleLeafHash(utf8Bytes(canonicalJson(proofRes.entry))) : null;
    const incOk =
      Boolean(leaf) &&
      verifyMerkleInclusion(
        leaf,
        proofRes.index,
        proofRes.size,
        (proofRes.audit_path || []).map(hexToBytes),
        hexToBytes(log.root)
      );
    let prefixRootOk = true;
    if (sinceSize > 0 && sinceSize <= 50) {
      const pEntries = prefixEntriesRes?.ok && Array.isArray(prefixEntriesRes.entries) ? prefixEntriesRes.entries : [];
      const rebuiltPrefix =
        pEntries.length === sinceSize
          ? bytesToHex(merkleTreeHead(pEntries.map((e) => merkleLeafHash(utf8Bytes(canonicalJson(e))))))
          : null;
      prefixRootOk = Boolean(rebuiltPrefix && rebuiltPrefix === headRes?.consistency?.first_root);
    }
    const consPath = (headRes?.consistency?.consistency_path || []).map(hexToBytes);
    const consOk =
      Boolean(headRes?.ok && headRes.consistency) &&
      (sinceSize === 0 || sinceSize === headRes.size || consPath.length > 0) &&
      prefixRootOk &&
      verifyMerkleConsistency(
        sinceSize,
        headRes.size,
        consPath,
        hexToBytes(headRes.consistency.first_root),
        hexToBytes(headRes.root)
      );
    consistencyDetail = `size=${log.size} consistency=${sinceSize}->${headRes?.size} (${consPath.length} hashes)`;
    logProofOk = incOk && consOk;
  }
  record(
    v3
      ? "Public Sounding log dual-signed checkpoint (log Ed25519 + ML-DSA-65), inclusion, and consistency proofs"
      : "Public Sounding log checkpoint, inclusion, and non-trivial consistency proofs",
    logProofOk,
    consistencyDetail
  );

  // Verify /anchor.json sounding_log_anchor DSSE under dedicated log key (+ companion ML-DSA-65 PAE on v3).
  const lBlock = anchor.sounding_log_anchor;
  const lDsse = lBlock?.envelope ? await verifyDsseEnvelope(logKey, LOG_ANCHOR_PAYLOAD_TYPE, lBlock.envelope) : null;
  const lDsseWrongKey = lBlock?.envelope
    ? (await verifyDsseEnvelope(manifestKey, LOG_ANCHOR_PAYLOAD_TYPE, lBlock.envelope)) ||
      (v3 ? await verifyDsseEnvelope(onlineKey, LOG_ANCHOR_PAYLOAD_TYPE, lBlock.envelope) : null)
    : null;
  const expectedLogPemB64 = b64Encode(utf8Bytes(ed25519RawToSpkiPem(b64urlDecode(logJwk.x))));
  const lPqOk =
    !v3 ||
    Boolean(
      logPq &&
        lBlock?.pq_signature?.kid === logPq.kid &&
        verifyDssePq(logPq.pub, LOG_ANCHOR_PAYLOAD_TYPE, lBlock.envelope, lBlock.pq_signature.sig).ok
    );
  const lBlockOk = Boolean(
    lDsse &&
      !lDsseWrongKey &&
      lPqOk &&
      lDsse.iss === did &&
      lBlock.verifier_pem_b64 === expectedLogPemB64 &&
      lBlock.envelope_sha256 === sha256Hex(utf8Bytes(canonicalJson(lBlock.envelope))) &&
      lBlock.payload_sha256 === sha256Hex(b64Decode(lBlock.envelope.payload)) &&
      (lDsse.size === log.size ? lDsse.root === log.root && lDsse.checkpoint_sha256 === sha256Hex(utf8Bytes(log.checkpoint)) : lDsse.size >= 0)
  );
  record(
    v3
      ? "/anchor.json sounding log DSSE verifies under dedicated log Ed25519 + ML-DSA-65 keys only"
      : "/anchor.json sounding log DSSE verifies under online key only",
    lBlockOk,
    lDsse ? `size=${lDsse.size} ${lBlock?.envelope_sha256?.slice(0, 16)}...` : "missing or invalid"
  );

  // 6. On cf-sig-v3: verify stateless presentation_challenge nonce under dedicated challenge key + HMAC tag, and Inventory #3.
  if (v3) {
    const chRes = (
      await callMcp(origin, "tools/call", { name: "presentation_challenge", arguments: { purpose: "descent_begin" } }, fetchImpl)
    )?.structuredContent;
    const chClaims = chRes?.ok
      ? await verifyCompactJws(challengeKey, makeProtectedHeaderB64u("cf-nonce+jwt", challengeJwk.kid), chRes.challenge_token)
      : null;
    record(
      "Stateless presentation_challenge issues fresh server nonce under dedicated challenge key with HMAC-SHA-256 MAC",
      Boolean(chClaims && chClaims.iss === did && chClaims.n === chRes.nonce && typeof chClaims.mac === "string"),
      chRes?.ok ? `purpose=${chRes.purpose} ttl=${chRes.expires_in}s` : String(chRes?.error || "failed")
    );

    const { json: inv } = await fetchJson(`${origin}/cryptography.json`, {}, fetchImpl);
    const inUse = new Set((inv.algorithms || []).filter((a) => a.status === "in_use").map((a) => a.id));
    const retired = new Set((inv.algorithms || []).filter((a) => a.status === "retired").map((a) => a.id));
    record(
      "Cryptographic inventory (#3: independent ml-dsa-65@2, wesolowski-vdf-rsa2048@1, argon2id@1, hmac-sha-256@1)",
      Number.isInteger(inv.inventory) &&
        inv.inventory >= 3 &&
        inUse.has("ml-dsa-65@2") &&
        inUse.has("wesolowski-vdf-rsa2048@1") &&
        inUse.has("argon2id@1") &&
        inUse.has("hmac-sha-256@1") &&
        retired.has("ml-dsa-65@1") &&
        retired.has("scrypt@1"),
      `inventory=#${inv.inventory} keys=${inv?.keys?.published?.length}`
    );
  }

  // 7. Sounding v2 offline primitive verification against live sounding_test_vector.
  const vec = (await callMcp(origin, "tools/call", { name: "sounding_test_vector", arguments: {} }, fetchImpl))?.structuredContent;
  let tvOk = false;
  if (vec?.ok && vec.test_only === true && vec.manifest_root === manifest.root) {
    const callsign = decodeMorseTimeline(vec.beacon.keying_ms);
    const { plain } = recoverStreamWithKnownPrefix(hexToBytes(vec.stream_hex), utf8Bytes(callsign));
    const { generations, lifeSeed, leafIndex, salt } = parseDecipheredInstruction(plain, vec.manifest_size);
    const life = lifeDigest(lifeSeed, generations);
    const k = await deriveSoundingKey(
      callsign,
      life,
      docBytesByIndex.get(leafIndex),
      salt,
      rootBytes,
      leafIndex,
      vec.manifest_size
    );
    const vecChallenge = vec.challenge ?? vec.token;
    const th = sha256(utf8Bytes(vecChallenge));
    const pkBytes = hexToBytes(vec.submission.pk_hex);
    const ctrBytes = hexToBytes(vec.submission.ctr_hex);
    const pow = sha256(utf8Bytes(DOMAIN_POW), new Uint8Array([0x00]), th, k, pkBytes, ctrBytes);
    const solverKey = await crypto.subtle.importKey("raw", pkBytes, "Ed25519", false, ["verify"]);
    const sigOk = await crypto.subtle.verify(
      "Ed25519",
      solverKey,
      hexToBytes(vec.submission.sig_hex),
      new Uint8Array([...utf8Bytes(DOMAIN_POP), 0x00, ...th, ...k, ...pkBytes, ...ctrBytes])
    );
    tvOk =
      callsign === vec.submission.callsign &&
      bytesToHex(life) === vec.submission.life_hex &&
      bytesToHex(k) === vec.submission.k_hex &&
      countLeadingZeroBits(pow) >= vec.difficulty &&
      sigOk &&
      verifyMerkleInclusion(
        leafHashes[leafIndex],
        leafIndex,
        vec.manifest_size,
        vec.submission.audit_path.map(hexToBytes),
        rootBytes
      );
  }
  record("Sounding v2 offline primitive verification (sounding_test_vector)", tvOk, vec?.submission?.callsign || "failed");

  return { ok: checks.every((c) => c.ok), origin, checks };
}
