/**
 * Independent end-to-end verifier for candlefish.ai (or any compatible host):
 * 1. DNS TXT _candlefish-keys.<host> vs /.well-known/jwks.json and /.well-known/did.json
 * 2. Offline-signed RFC 6962 Merkle manifest (/manifest.json) + STH history + all leaf bytes & proofs
 * 3. Online-signed page asset statement (/assets.json) + all asset bytes
 * 4. Independent Sigstore Rekor transparency anchor (/anchor.json + live Rekor inclusion/SET/checkpoint)
 * 5. Public append-only Sounding log (/soundings.json + inclusion & consistency proofs)
 * 6. Sounding v2 offline primitive check via sounding_test_vector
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
  eqBytes,
  hexToBytes,
  importEd25519PublicJwk,
  LOG_ANCHOR_PAYLOAD_TYPE,
  makeProtectedHeaderB64u,
  MANIFEST_ANCHOR_PAYLOAD_TYPE,
  merkleAuditPath,
  merkleLeafHash,
  merkleTreeHead,
  sha256,
  sha256Hex,
  utf8Bytes,
  verifyCompactJws,
  verifyDsseEnvelope,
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

export function parseDnsPin(txtRecords) {
  for (const parts of txtRecords) {
    const joined = Array.isArray(parts) ? parts.join("") : String(parts);
    const m = /^v=cf1;\s*manifest=([A-Za-z0-9_-]{43});\s*online=([A-Za-z0-9_-]{43})$/.exec(joined.trim());
    if (m) return { manifest: m[1], online: m[2], raw: joined.trim() };
  }
  return null;
}

export async function verifySite(
  rawOrigin = "https://candlefish.ai",
  { skipDns = false, skipRekor = false, fetchImpl = globalThis.fetch, dnsResolveTxt = resolveTxt } = {}
) {
  const origin = rawOrigin.replace(/\/+$/, "");
  const host = new URL(origin).hostname;
  const did = `did:web:${host}`;
  const checks = [];
  const record = (name, ok, detail = "") => {
    checks.push({ name, ok: Boolean(ok), detail });
    return Boolean(ok);
  };

  // 1. Keys: JWKS, DID, key roles from facts.json, and DNS TXT _candlefish-keys.<host>.
  const [{ json: jwks }, { json: didDoc }, { json: facts }] = await Promise.all([
    fetchJson(`${origin}/.well-known/jwks.json`, {}, fetchImpl),
    fetchJson(`${origin}/.well-known/did.json`, {}, fetchImpl),
    fetchJson(`${origin}/facts.json`, {}, fetchImpl),
  ]);

  const roleMap = new Map((facts?.verification?.keys || []).map((k) => [k.role, k.kid]));
  const jwkByKid = new Map();
  let thumbprintsOk = Array.isArray(jwks.keys) && jwks.keys.length >= 2;
  for (const jwk of jwks.keys || []) {
    const raw = b64urlDecode(jwk.x);
    const computedKid = raw && raw.length === 32 ? ed25519JwkThumbprintFromRaw(raw) : null;
    if (!computedKid || computedKid !== jwk.kid) thumbprintsOk = false;
    else jwkByKid.set(jwk.kid, jwk);
  }
  const manifestJwk = jwkByKid.get(roleMap.get("manifest"));
  const onlineJwk = jwkByKid.get(roleMap.get("online"));
  record(
    "JWKS RFC 7638 thumbprints and key roles",
    thumbprintsOk && Boolean(manifestJwk && onlineJwk && manifestJwk.kid !== onlineJwk.kid),
    manifestJwk && onlineJwk ? `manifest=${manifestJwk.kid.slice(0, 12)}... online=${onlineJwk.kid.slice(0, 12)}...` : "missing keys"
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
  record(
    "DID document agrees with JWKS (kid and Ed25519 x key material)",
    didDoc.id === did && didMatchesJwk(manifestJwk) && didMatchesJwk(onlineJwk),
    didDoc.id
  );

  if (!skipDns) {
    let dnsPin = null;
    try {
      const txt = await dnsResolveTxt(`_candlefish-keys.${host}`);
      dnsPin = parseDnsPin(txt);
    } catch (err) {
      record("DNS TXT _candlefish-keys pin", false, err.message);
    }
    if (dnsPin !== null || checks[checks.length - 1]?.name !== "DNS TXT _candlefish-keys pin") {
      record(
        "DNS TXT _candlefish-keys pin",
        Boolean(dnsPin && manifestJwk && onlineJwk && dnsPin.manifest === manifestJwk.kid && dnsPin.online === onlineJwk.kid),
        dnsPin ? `manifest=${dnsPin.manifest.slice(0, 12)}... online=${dnsPin.online.slice(0, 12)}...` : "no v=cf1 TXT record"
      );
    }
  }

  if (!manifestJwk || !onlineJwk) {
    return { ok: false, origin, checks };
  }

  const [manifestKey, onlineKey] = await Promise.all([
    importEd25519PublicJwk(manifestJwk),
    importEd25519PublicJwk(onlineJwk),
  ]);

  // 2. Offline Merkle manifest, STH, history chain, live document digests, and RFC 9162 proofs.
  const { json: manifest } = await fetchJson(`${origin}/manifest.json`, {}, fetchImpl);
  const sth = await verifyCompactJws(manifestKey, makeProtectedHeaderB64u("cf-sth+jwt", manifestJwk.kid), manifest.sth);
  const sthWrongKey = await verifyCompactJws(onlineKey, makeProtectedHeaderB64u("cf-sth+jwt", onlineJwk.kid), manifest.sth);
  record(
    "Manifest STH verifies under offline manifest key only",
    Boolean(sth && !sthWrongKey && sth.iss === did && sth.root === manifest.root && sth.size === manifest.size),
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

  // Verify every leaf inclusion proof both locally and via MCP manifest_proof for the first entry.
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

  // 3. Page assets statement (/assets.json).
  const { json: assets } = await fetchJson(`${origin}/assets.json`, {}, fetchImpl);
  const assetClaims = await verifyCompactJws(onlineKey, makeProtectedHeaderB64u("cf-assets+jwt", onlineJwk.kid), assets.statement);
  const recomputedAssetsDigest = sha256Hex(utf8Bytes(canonicalJson(assets.entries || [])));
  let assetBytesOk = 0;
  for (const entry of assets.entries || []) {
    const { bytes } = await fetchBytes(`${origin}${entry.path}`, {}, fetchImpl);
    if (sha256Hex(bytes) === entry.sha256 && bytes.length === entry.len) assetBytesOk++;
  }
  record(
    "Page asset statement (/assets.json) and live asset digests",
    Boolean(
      assetClaims &&
        assetClaims.iss === did &&
        assetClaims.digest === assets.digest &&
        recomputedAssetsDigest === assets.digest &&
        assetBytesOk === (assets.entries || []).length
    ),
    `${assetBytesOk}/${(assets.entries || []).length} assets`
  );

  // 4. Transparency anchor (/anchor.json) + live Sigstore Rekor proof.
  const { json: anchor } = await fetchJson(`${origin}/anchor.json`, {}, fetchImpl);
  const mBlock = anchor.manifest_anchor;
  const mDsse = await verifyDsseEnvelope(manifestKey, MANIFEST_ANCHOR_PAYLOAD_TYPE, mBlock?.envelope);
  const mDsseWrongKey = await verifyDsseEnvelope(onlineKey, MANIFEST_ANCHOR_PAYLOAD_TYPE, mBlock?.envelope);
  const expectedManifestPemB64 = b64Encode(utf8Bytes(ed25519RawToSpkiPem(b64urlDecode(manifestJwk.x))));
  const mBlockOk = Boolean(
    mDsse &&
      !mDsseWrongKey &&
      mDsse.iss === did &&
      mDsse.root === manifest.root &&
      mDsse.size === manifest.size &&
      mDsse.sth_sha256 === sha256Hex(utf8Bytes(manifest.sth)) &&
      mBlock.verifier_pem_b64 === expectedManifestPemB64 &&
      mBlock.envelope_sha256 === sha256Hex(utf8Bytes(canonicalJson(mBlock.envelope))) &&
      mBlock.payload_sha256 === sha256Hex(b64Decode(mBlock.envelope.payload))
  );
  record("/anchor.json manifest DSSE verifies under offline manifest key", mBlockOk, mBlock?.envelope_sha256?.slice(0, 16) + "...");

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

  // 5. Public append-only Sounding log (/soundings.json), sounding_log_anchor DSSE, inclusion, and non-trivial consistency proofs.
  const { json: log } = await fetchJson(`${origin}/soundings.json`, {}, fetchImpl);
  const logCp = await verifyCompactJws(onlineKey, makeProtectedHeaderB64u("cf-log+jwt", onlineJwk.kid), log.checkpoint);
  let logProofOk = Boolean(logCp && logCp.iss === did && logCp.size === log.size && logCp.root === log.root);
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
  record("Public Sounding log checkpoint, inclusion, and non-trivial consistency proofs", logProofOk, consistencyDetail);

  // Verify /anchor.json sounding_log_anchor DSSE under online key only (and consistent with /soundings.json).
  const lBlock = anchor.sounding_log_anchor;
  const lDsse = lBlock?.envelope ? await verifyDsseEnvelope(onlineKey, LOG_ANCHOR_PAYLOAD_TYPE, lBlock.envelope) : null;
  const lDsseWrongKey = lBlock?.envelope ? await verifyDsseEnvelope(manifestKey, LOG_ANCHOR_PAYLOAD_TYPE, lBlock.envelope) : null;
  const expectedOnlinePemB64 = b64Encode(utf8Bytes(ed25519RawToSpkiPem(b64urlDecode(onlineJwk.x))));
  const lBlockOk = Boolean(
    lDsse &&
      !lDsseWrongKey &&
      lDsse.iss === did &&
      lBlock.verifier_pem_b64 === expectedOnlinePemB64 &&
      lBlock.envelope_sha256 === sha256Hex(utf8Bytes(canonicalJson(lBlock.envelope))) &&
      lBlock.payload_sha256 === sha256Hex(b64Decode(lBlock.envelope.payload)) &&
      (lDsse.size === log.size ? lDsse.root === log.root && lDsse.checkpoint_sha256 === sha256Hex(utf8Bytes(log.checkpoint)) : lDsse.size >= 0)
  );
  record(
    "/anchor.json sounding log DSSE verifies under online key only",
    lBlockOk,
    lDsse ? `size=${lDsse.size} ${lBlock?.envelope_sha256?.slice(0, 16)}...` : "missing or invalid"
  );

  // 6. Sounding v2 offline primitive verification against live sounding_test_vector.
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
