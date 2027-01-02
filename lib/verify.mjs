/**
 * Independent end-to-end verifier for candlefish.ai (or any compatible host):
 * 1. Built-in 10-key pins for candlefish.ai + DNSSEC TXT _candlefish-keys.<host> (v=cf1, v=cf2-pq, v=cf2-roles, v=cf3-slh) via two validating DoH resolvers vs JWKS, DID, and facts.json
 * 2. Offline triple-signed RFC 6962 Merkle manifest (/manifest.json: Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128s) + STH history + all leaf bytes & proofs
 * 3. Dedicated assets-role dual-signed page asset statement (/assets.json), served assets, and offline /release.json binding
 * 4. Independent Sigstore Rekor transparency anchors (/anchor.json DSSE + ML-DSA-65 PAE + live Rekor proof)
 * 5. Public append-only Sounding/Descent log (/soundings.json dual-signed under dedicated log keys + proofs)
 * 6. A fresh signed nonce (presentation_challenge), the cryptography inventory (revision 10 or later with SLH-DSA; 3 or later otherwise) and the Sounding v2 vector
 */

import { createHash } from "node:crypto";
import { parseStrictJson } from "./strict-json.mjs";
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
  ML_DSA_65_UNAVAILABLE_REASON,
  pqPublicBytesFromJwk,
  sha256,
  sha256Hex,
  SIG_POLICY_V3,
  SLH_ALG,
  slhPublicBytesFromJwk,
  utf8Bytes,
  utf8Decode,
  validateJwksHandoverKeys,
  verifyCompactJws,
  verifyDsseEnvelope,
  verifyDssePq,
  verifyHybridJws,
  verifyManifestHandover,
  verifyManifestSlh,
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
/** Far above any document of these sites, and far below what would hurt the machine this runs on. */
const MAX_DOCUMENT_BYTES = 16 * 1024 * 1024;
const MAX_DOCUMENTS_BYTES = 64 * 1024 * 1024;
const MAX_LIST_LENGTH = 100_000;
/** How far this machine's clock may be off before a fresh nonce looks old, or not made yet. README.md says so. */
const CLOCK_TOLERANCE_S = 300;
const MAX_DNS_BYTES = 256 * 1024;
const MAX_FILE_BYTES = 512 * 1024 * 1024;
const RANGE_PROBE_BYTES = 4096;

export const THIRD_SIGNATURE_UNCHECKED_NOTE =
  "Manifest carries a third signature (sth_slh). This version did not check the third signature.";

export const RELEASE_MISMATCH_ERROR = "these are not the files that were released";

export const NO_RELEASE_DOCUMENT_NOTE =
  "Manifest does not list /release.json. This site does not bind page files in /assets.json to the offline manifest.";

/**
 * The sites whose signed list has /release.json, each with the day it came. A list without it is an older one, put back.
 * Its signatures are still good, so without this rule it would hide that the page files are not the released ones.
 */
export const RELEASE_DOCUMENT_SINCE = Object.freeze({ "candlefish.ai": "2026-12-23" });

export function releaseMissingError(since) {
  return `this site has signed /release.json since ${since}, and the list it serves now does not have it`;
}

export const NO_REKOR_ENTRY_ERROR =
  "no Rekor entry found for manifest envelope hash. The site sends one a few minutes after each release, so if there has just been one, try again in a quarter of an hour";

export const LOG_HEAD_NOT_AT_REKOR_NOTE =
  "Rekor has no entry for the log's present head, so that head was not checked there. The site sends one at each release, and the log may have grown since.";

export function handoverOverError(handover, who) {
  return `${who} still names the key that was replaced (${handover.from.slice(0, 12)}...), and the handover from it ended on ${new Date(handover.not_after * 1000).toISOString().slice(0, 10)}`;
}

export const UNKNOWN_KEYS_ERROR =
  "These are not the keys this version knows. Either Candlefish has changed them, and a newer version of this tool will say so, or somebody has.";

export function unknownSiteKeysNote(host) {
  return `This version knows no keys for ${host}. Checking with the keys from the site and DNS.`;
}

const ED25519_ROLES = Object.freeze(["manifest", "online", "log", "assets", "challenge"]);
const PQ_ROLES = Object.freeze(["manifest", "online", "log", "assets"]);

/**
 * The ten signing key IDs of candlefish.ai (5 Ed25519 RFC 7638 thumbprints + 4 ML-DSA-65 RFC 9964 thumbprints +
 * 1 SLH-DSA-SHA2-128s manifest AKP thumbprint), pinned in this tool so changing both the site and its DNS inside
 * one account is caught. Beside them stands the spare key's ID (ML-DSA-65, in DNS as v=cf3-standby), which is not one of the ten.
 */
export const KNOWN_SITE_KEYS = Object.freeze({
  "candlefish.ai": Object.freeze({
    ed25519: Object.freeze({
      manifest: "TKMzx-LdKivtgtqe5dLo0Mqm73ivPYg2wgWvEuwiJyE",
      online: "gxS3fJfvXRSZTvm1a1QU_pml5ruU2x3mtCi6PvGIEKs",
      log: "aJ6Gc37Y0Ln_NqUKRXV2moC_11n4ZpyR_mz4uv2wkr4",
      assets: "C42BhMitUL95XFMX0ayrxB8hiDpaxFN_PqWc5O5ViEw",
      challenge: "maiqAPSRSDwxezyWCJn2HwPTdxTj4Ql75z0KCdYnmFA",
    }),
    ml_dsa_65: Object.freeze({
      manifest: "zpKe0ZRytNxEN2lJzHc_iRvKOeNfw7cDhescsWdO41s",
      online: "WZBVi4GtWN7VqFnkJRj8t-SNOWQLEw5IzbbuptWkqno",
      log: "lCn3sjry_MCUV1D4UaaIthY2-xZabvpAzK-53vPP8I4",
      assets: "eaLMWZ2fK2fC3TU54DPJ-lkE4s6W15McF09v_Fzt8cM",
    }),
    slh_dsa_sha2_128s: Object.freeze({
      manifest: "llCTq87vniZiZICnyvMg-EbK-M3bVb-LXNKpe5eiUuY",
    }),
    // The spare key for manifest_pq. It signs nothing in normal times, and a recovery counts only when this one signed it.
    ml_dsa_65_standby: "40Q0QPq2lqlOHWNgfPlUKzzIkxFU3YeEjljAu6mo34E",
  }),
});

export const DEFAULT_DOH_RESOLVERS = Object.freeze([
  Object.freeze({
    name: "Cloudflare",
    url: "https://cloudflare-dns.com/dns-query?name={name}&type=TXT&do=1",
  }),
  Object.freeze({
    name: "Google",
    url: "https://dns.google/resolve?name={name}&type=TXT&do=1",
  }),
]);

// A member of a dictionary (RFC 9651) and its parameters. Digest fields are such dictionaries, with one member for
// each hash: "sha-256=:...:, sha-512=:...:". Several header lines arrive joined with commas, as one dictionary.
const SF_KEY = "[a-z*][a-z0-9_.*-]*";
const SF_STRING = '"(?:[ !#-\\[\\]-~]|\\\\["\\\\])*"';
const SF_DISPLAYED = "(?:[ !#$&-~]|%[0-9a-f]{2})*"; // percent-encoded UTF-8
const SF_ITEM = [
  ":(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}={0,2}|[A-Za-z0-9+/]{3}=?)?:", // bytes; some or all of the padding may be missing
  SF_STRING,
  `%"${SF_DISPLAYED}"`,
  "@-?[0-9]{1,15}", // date
  "\\?[01]", // boolean
  "-?[0-9]{1,12}\\.[0-9]{1,3}", // decimal
  "-?[0-9]{1,15}", // integer
  "[A-Za-z*][!#$%&'*+.^_`|~A-Za-z0-9:/-]*", // token
].join("|");
const SF_QUOTED = new RegExp(`${SF_STRING}|%"(${SF_DISPLAYED})"`, "g");
const SF_MEMBER = new RegExp(`^(${SF_KEY})(?:=(${SF_ITEM}))?(?:; *${SF_KEY}(?:=(?:${SF_ITEM}))?)*[ \\t]*(?=,|$)`);

/** The bytes a digest field gives for sha-256. Null when it gives none, or is not such a dictionary. */
export function sha256OfDigestField(field) {
  if (/[^\t\x20-\x7e]/.test(field)) return null; // ASCII only, so the space that is trimmed below is a space or a tab
  let rest = field.trim();
  let found = null;
  while (rest) {
    const member = SF_MEMBER.exec(rest);
    if (!member) return null;
    try {
      for (const [, display] of member[0].matchAll(SF_QUOTED)) decodeURIComponent(display ?? "");
    } catch {
      return null; // a display string that is not UTF-8
    }
    if (member[1] === "sha-256") found = member[2] ?? null; // of two with one name, the last counts
    rest = rest.slice(member[0].length);
    if (!rest) break;
    rest = rest.slice(1).trimStart();
    if (!rest) return null;
  }
  return found?.startsWith(":") ? new Uint8Array(Buffer.from(found.slice(1, -1), "base64")) : null;
}

/**
 * Whether an answer's own digest fields name these bytes, which are the ones fetch gives: any gzip is undone.
 * Unencoded-Digest is of just those bytes. Repr-Digest (RFC 9530) covers the content coding, so on a coded answer it
 * is of other bytes than we have, and says nothing here. On an answer without coding it is of the same bytes.
 * So a coded answer needs Unencoded-Digest, and any other needs at least one of the two. Each that is compared has to
 * give the right SHA-256. Hashes of other kinds beside it are passed over.
 */
export function digestFieldsAgree(headers, digestBytes) {
  const right = (field) => {
    const said = sha256OfDigestField(field);
    return said !== null && bytesToHex(said) === bytesToHex(digestBytes);
  };
  const unencoded = headers.get("unencoded-digest");
  const repr = headers.get("repr-digest");
  const coded = (headers.get("content-encoding") || "").split(",").some((c) => !["", "identity"].includes(c.trim().toLowerCase()));
  if (coded) return unencoded !== null && right(unencoded);
  return (unencoded !== null || repr !== null) && (unencoded === null || right(unencoded)) && (repr === null || right(repr));
}

/** Hands on an answer piece by piece, no further than `limit`. A longer one is an error, before it can fill the memory. */
async function readAtMostInto(res, limit, url, take) {
  const tooLong = () => new RangeError(`${url} is longer than the ${limit} bytes it may have`);
  if (Number(res.headers.get("content-length")) > limit && !res.headers.get("content-encoding")) throw tooLong();
  let size = 0;
  const reader = res.body?.getReader();
  while (reader) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > limit) {
      await reader.cancel().catch(() => {});
      throw tooLong();
    }
    take(value);
  }
  return size;
}

/** An answer's bytes. */
async function readAtMost(res, limit, url) {
  const parts = [];
  const bytes = new Uint8Array(await readAtMostInto(res, limit, url, (part) => parts.push(part)));
  let at = 0;
  for (const part of parts) {
    bytes.set(part, at);
    at += part.length;
  }
  return bytes;
}

export async function fetchJson(url, init = {}, fetchImpl = globalThis.fetch) {
  const res = await fetchImpl(url, { ...init, signal: init.signal ?? AbortSignal.timeout(TIMEOUT_MS) });
  const path = new URL(url).pathname;
  const limit = path === "/manifest.json" ? 4 * 1024 * 1024 : path === "/.well-known/jwks.json" ? 256 * 1024 : MAX_DOCUMENT_BYTES;
  const text = utf8Decode(await readAtMost(res, limit, url));
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}: ${text.slice(0, 200)}`);
  let json;
  try {
    json = parseStrictJson(text, limit);
  } catch (err) {
    throw new Error(err instanceof RangeError ? `${url}: ${err.message}` : `${url} is not JSON`);
  }
  return { status: res.status, headers: res.headers, json, text };
}

export async function fetchBytes(url, init = {}, fetchImpl = globalThis.fetch, limit = MAX_DOCUMENT_BYTES) {
  const res = await fetchImpl(url, { ...init, signal: init.signal ?? AbortSignal.timeout(TIMEOUT_MS) });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
  return { status: res.status, headers: res.headers, bytes: await readAtMost(res, limit, url) };
}

/** The SHA-256 and the length of a file that is not kept. */
async function fetchDigest(url, fetchImpl, limit) {
  const res = await fetchImpl(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const hash = createHash("sha256");
  const len = await readAtMostInto(res, limit, url, (part) => hash.update(part));
  return { len, sha256: hash.digest("hex") };
}

/* ---- the shape a document must have before anything is worked out from it ---- */

const isObject = (v) => Boolean(v) && typeof v === "object" && !Array.isArray(v);
const isText = (v) => typeof v === "string" && v.length > 0;
const isDigest = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
const isCount = (v) => Number.isSafeInteger(v) && v >= 0;
const listOf = (test) => (v) => Array.isArray(v) && v.length <= MAX_LIST_LENGTH && v.every(test);
const orAbsent = (test) => (v) => v === undefined || test(v);
const isListedFile = (e) =>
  isObject(e) && typeof e.path === "string" && /^\/(?!\/)/.test(e.path) && isText(e.type) && isDigest(e.sha256) && isCount(e.len);

/** The document itself, or an error that names it and the field that is not as it has to be. */
function wellFormed(name, doc, fields) {
  if (!isObject(doc)) throw new Error(`${name} is not a JSON object`);
  for (const [field, test] of Object.entries(fields)) {
    const value = field.split(".").reduce((v, key) => (isObject(v) ? v[key] : undefined), doc);
    if (!test(value)) throw new Error(`${name}: "${field}" is missing or malformed`);
  }
  return doc;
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
  if (!isObject(json)) throw new Error(`MCP ${method}: the answer is not a JSON object`);
  if (json.error) throw new Error(`MCP ${method} error ${json.error?.code}: ${json.error?.message}`);
  if (!isObject(json.result)) throw new Error(`MCP ${method}: the answer has no result`);
  return json.result;
}

/**
 * Parse a DoH JSON TXT `data` field, handling unquoted strings (Google DoH),
 * single quoted strings (Cloudflare DoH), and split RFC 1035 quoted character strings.
 */
export function parseDohTxtData(raw) {
  if (typeof raw !== "string" || raw.length > 65536 || /[\x7f-\x9f]/.test(raw)) return null;
  const s = raw.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
  if (!s) return "";
  const quoted = s[0] === '"';
  let out = "", at = 0, total = 0;
  const segment = (hasQuotes) => {
    let bytes = 0;
    while (at < s.length) {
      let ch = s[at++], escapedByte = false;
      if (ch === '"') return hasQuotes ? true : false;
      if (ch === "\\") {
        if (at >= s.length) return false;
        if (/[0-9]/.test(s[at])) {
          const digits = s.slice(at, at + 3);
          if (!/^[0-9]{3}$/.test(digits) || Number(digits) > 255) return false;
          ch = String.fromCharCode(Number(digits)); at += 3; escapedByte = true;
        } else ch = s[at++];
      }
      if (!escapedByte && /[\ud800-\udbff]/.test(ch)) {
        if (!/[\udc00-\udfff]/.test(s[at] || "")) return false;
        ch += s[at++];
      } else if (!escapedByte && /[\udc00-\udfff]/.test(ch)) return false;
      if (/[\x00-\x1f\x7f-\x9f]/.test(ch)) return false;
      const length = escapedByte ? 1 : Buffer.byteLength(ch);
      bytes += length; total += length;
      if ((hasQuotes && bytes > 255) || total > 4096) return false;
      out += ch;
    }
    return !hasQuotes;
  };
  if (!quoted) return segment(false) ? out : null;
  while (at < s.length) {
    if (s[at++] !== '"' || !segment(true)) return null;
    if (at < s.length && !/[ \t\r\n]/.test(s[at])) return null;
    while (/[ \t\r\n]/.test(s[at] || "\0")) at++;
  }
  return out;
}

/** The dedicated pin label accepts only these published record versions, with ASCII space or tab around fields. */
function parsePinRecords(txtRecords, decodePresentation) {
  const out = { cf1: null, cf2Pq: null, cf2Roles: null, cf3Slh: null, cf3Standby: null, cf3Next: null, duplicates: [], malformed: [] };
  if (!Array.isArray(txtRecords) || txtRecords.length > 128) { out.malformed.push("records"); return out; }
  const versions = {
    cf1: ["cf1", ["manifest", "online"]],
    "cf2-pq": ["cf2Pq", ["manifest_pq", "online_pq", "log_pq", "assets_pq"]],
    "cf2-roles": ["cf2Roles", ["log", "assets", "challenge"]],
    "cf3-slh": ["cf3Slh", ["manifest_slh"]],
    "cf3-standby": ["cf3Standby", ["manifest_pq_standby"]],
    "cf3-next": ["cf3Next", ["manifest_pq_next"]],
  };
  const seen = new Set();
  let total = 0;
  for (const record of txtRecords) {
    // Node's DNS API supplies already separated character strings.
    const separated = Array.isArray(record) && record.length > 0 && record.every((s) => typeof s === "string" && Buffer.byteLength(s) <= 255);
    const raw = separated ? record.join("") : record;
    if (typeof raw !== "string" || (total += Buffer.byteLength(raw)) > 65536) { out.malformed.push("record"); continue; }
    const decoded = decodePresentation && !separated ? parseDohTxtData(raw) : raw;
    if (decoded === null || decoded.length > 4096 || /[^\t\x20-\x7e]/.test(decoded)) {
      out.malformed.push("unknown or malformed record"); continue;
    }
    const joined = decoded?.replace(/^[ \t]+|[ \t]+$/g, "") ?? null;
    const version = joined === null ? null : /^v=(cf1|cf2-pq|cf2-roles|cf3-slh|cf3-standby|cf3-next)(?:[ \t]*;|$)/.exec(joined)?.[1];
    if (!version) { out.malformed.push("unknown or malformed record"); continue; }
    const tag = `v=${version}`, [field, keys] = versions[version];
    if (seen.has(tag)) { if (!out.duplicates.includes(tag)) out.duplicates.push(tag); out[field] = null; continue; }
    seen.add(tag);
    const fields = joined.split(";").map((field) => field.replace(/^[ \t]+|[ \t]+$/g, ""));
    const values = {};
    let valid = fields.length === keys.length + 1;
    for (const fieldText of fields.slice(1)) {
      const match = /^([a-z_]+)=([A-Za-z0-9_-]{43})$/.exec(fieldText);
      if (!match || !keys.includes(match[1]) || Object.hasOwn(values, match[1]) || b64urlDecode(match[2])?.length !== 32) { valid = false; break; }
      values[match[1]] = match[2];
    }
    if (!valid || keys.some((key) => !Object.hasOwn(values, key))) { out.malformed.push(tag); continue; }
    out[field] = { ...values, raw: joined };
  }
  return out;
}

/** Accept raw DoH presentation strings or Node DNS character-string arrays, decoding presentation once. */
export function parseDnsPins(txtRecords) {
  return parsePinRecords(txtRecords, true);
}

/** Backwards-compatible v=cf1 parser. */
export function parseDnsPin(txtRecords) {
  const pins = parseDnsPins(txtRecords);
  return pins.malformed.length || pins.duplicates.length ? null : pins.cf1;
}

function normalizeDnsName(name) {
  return String(name || "").toLowerCase().replace(/\.$/, "");
}

function canonicalPinSnapshot(pins, { ignoreManifestPq = false } = {}) {
  return canonicalJson({
    cf1: pins.cf1 ? { manifest: pins.cf1.manifest, online: pins.cf1.online } : null,
    cf2Pq: pins.cf2Pq
      ? {
          ...(ignoreManifestPq ? {} : { manifest_pq: pins.cf2Pq.manifest_pq }),
          online_pq: pins.cf2Pq.online_pq,
          log_pq: pins.cf2Pq.log_pq,
          assets_pq: pins.cf2Pq.assets_pq,
        }
      : null,
    cf2Roles: pins.cf2Roles
      ? { log: pins.cf2Roles.log, assets: pins.cf2Roles.assets, challenge: pins.cf2Roles.challenge }
      : null,
    cf3Slh: pins.cf3Slh ? { manifest_slh: pins.cf3Slh.manifest_slh } : null,
    cf3Standby: pins.cf3Standby ? { manifest_pq_standby: pins.cf3Standby.manifest_pq_standby } : null,
    ...(ignoreManifestPq ? {} : { cf3Next: pins.cf3Next ? { manifest_pq_next: pins.cf3Next.manifest_pq_next } : null }),
  });
}

/** Query one DNSSEC-validating DoH resolver for TXT records and verify AD=true. */
export async function queryDohTxt(recordName, resolver, fetchImpl = globalThis.fetch) {
  const expectedName = normalizeDnsName(recordName);
  const url = resolver.url.replace("{name}", encodeURIComponent(recordName));
  let res;
  try {
    res = await fetchImpl(url, {
      headers: { Accept: "application/dns-json" },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (err) {
    return {
      name: resolver.name,
      ok: false,
      reachable: false,
      ad: false,
      status: null,
      hasRrsig: false,
      error: err?.message || "network error",
      txtRecords: [],
      pins: null,
    };
  }
  if (!res.ok) {
    return {
      name: resolver.name,
      ok: false,
      reachable: false,
      ad: false,
      status: null,
      hasRrsig: false,
      error: `HTTP ${res.status}`,
      txtRecords: [],
      pins: null,
    };
  }
  let json;
  try {
    json = parseStrictJson(utf8Decode(await readAtMost(res, MAX_DNS_BYTES, url)), MAX_DNS_BYTES);
  } catch (err) {
    return {
      name: resolver.name,
      ok: false,
      reachable: false,
      ad: false,
      status: null,
      hasRrsig: false,
      error: err instanceof RangeError ? err.message : "invalid JSON response",
      txtRecords: [],
      pins: null,
    };
  }
  if (!json || typeof json !== "object" || Array.isArray(json)) {
    return {
      name: resolver.name,
      ok: false,
      reachable: false,
      ad: false,
      status: null,
      hasRrsig: false,
      error: "invalid DNS JSON payload",
      txtRecords: [],
      pins: null,
    };
  }
  const status = json.Status;
  const ad = json.AD === true;
  if (status !== 0) {
    return {
      name: resolver.name,
      ok: false,
      reachable: true,
      ad,
      status,
      hasRrsig: false,
      error: `DNS status ${status}`,
      txtRecords: [],
      pins: null,
    };
  }
  if (json.TC === true) {
    return {
      name: resolver.name,
      ok: false,
      reachable: true,
      ad,
      status,
      hasRrsig: false,
      error: "truncated DNS response (TC=true)",
      txtRecords: [],
      pins: null,
    };
  }
  if (json.CD === true) {
    return {
      name: resolver.name,
      ok: false,
      reachable: true,
      ad: false,
      status,
      hasRrsig: false,
      error: "DNSSEC checking disabled (CD=true)",
      txtRecords: [],
      pins: null,
    };
  }

  if (!Array.isArray(json.Answer) || json.Answer.length > 128 || json.Answer.some((ans) =>
      !isObject(ans) || !Number.isInteger(ans.type) || typeof ans.name !== "string" || normalizeDnsName(ans.name) !== expectedName ||
      (ans.type === 16 && typeof ans.data !== "string"))) {
    return { name: resolver.name, ok: false, reachable: true, ad, status, hasRrsig: false,
      error: "invalid DNS answer array or owner", txtRecords: [], pins: null };
  }
  const answers = json.Answer;
  const hasRrsig = answers.some((ans) => ans && ans.type === 46 && normalizeDnsName(ans.name) === expectedName);
  const txtRecords = [];
  for (const ans of answers) {
    if (!ans || ans.type !== 16 || typeof ans.data !== "string") continue;
    if (normalizeDnsName(ans.name) !== expectedName) continue;
    const parsed = parseDohTxtData(ans.data);
    if (parsed === null) {
      return {
        name: resolver.name,
        ok: false,
        reachable: true,
        ad,
        status,
        hasRrsig,
        error: "malformed TXT record quoting",
        txtRecords: [],
        pins: null,
      };
    }
    txtRecords.push(parsed);
  }
  const pins = parsePinRecords(txtRecords, false);
  if (!ad) {
    return {
      name: resolver.name,
      ok: false,
      reachable: true,
      ad: false,
      status,
      hasRrsig,
      error: "AD=false (DNS answer is not DNSSEC-authenticated)",
      txtRecords,
      pins,
    };
  }
  if (pins.duplicates.length > 0) {
    return {
      name: resolver.name,
      ok: false,
      reachable: true,
      ad: true,
      status,
      hasRrsig,
      error: `duplicate TXT records (${pins.duplicates.join(", ")})`,
      txtRecords,
      pins,
    };
  }
  if (pins.malformed.length > 0) {
    return {
      name: resolver.name,
      ok: false,
      reachable: true,
      ad: true,
      status,
      hasRrsig,
      error: `malformed TXT records (${pins.malformed.join(", ")})`,
      txtRecords,
      pins,
    };
  }
  return {
    name: resolver.name,
    ok: true,
    reachable: true,
    ad: true,
    status,
    hasRrsig,
    error: null,
    txtRecords,
    pins,
  };
}

/** Resolve and validate DNSSEC-authenticated TXT pins across at least two DoH resolvers. */
export async function resolveDnssecPins(
  recordName,
  { fetchImpl = globalThis.fetch, resolvers = DEFAULT_DOH_RESOLVERS } = {}
) {
  if (!Array.isArray(resolvers) || resolvers.length < 2) {
    return {
      ok: false,
      reason: "Could not check DNSSEC: fewer than two validating resolvers were configured.",
      results: [],
      pins: null,
    };
  }
  const results = await Promise.all(resolvers.map((r) => queryDohTxt(recordName, r, fetchImpl)));
  const summary = results.map((r) => `${r.name}: ${r.ok ? "AD=true" : r.error}`).join("; ");
  const anyUnreachable = results.some((r) => !r.reachable);
  if (anyUnreachable) {
    return {
      ok: false,
      reason: `Could not check DNSSEC from two resolvers (${summary}).`,
      results,
      pins: null,
    };
  }
  if (!results.every((r) => r.ok && r.ad === true)) {
    return {
      ok: false,
      reason: `DNSSEC validation failed (${summary}).`,
      results,
      pins: null,
    };
  }
  const firstSnapshot = canonicalPinSnapshot(results[0].pins);
  const exactAgree = results.every((r) => canonicalPinSnapshot(r.pins) === firstSnapshot);
  if (!exactAgree) {
    // By default, any resolver disagreement returns ok: false and pins: null so direct callers
    // fail closed. When resolvers differ ONLY on manifest_pq (and optional cf3-next presence),
    // return a split descriptor that verifySite/runChecks may accept ONLY after cryptographically
    // verifying a signed manifest handover covering every observed manifest_pq value.
    const baseSnapshot = canonicalPinSnapshot(results[0].pins, { ignoreManifestPq: true });
    const splitOnlyManifestPq = results.every((r) => canonicalPinSnapshot(r.pins, { ignoreManifestPq: true }) === baseSnapshot);
    const nextValues = [...new Set(results.map((r) => r.pins?.cf3Next?.manifest_pq_next).filter(Boolean))];
    if (splitOnlyManifestPq && nextValues.length <= 1) {
      const manifestPqKids = [...new Set(results.map((r) => r.pins?.cf2Pq?.manifest_pq).filter(Boolean))];
      const standbyKid = results[0].pins?.cf3Standby?.manifest_pq_standby || null;
      const nextKid = nextValues[0] || null;
      return {
        ok: false,
        splitManifestPq: true,
        manifestPqKids,
        standbyKid,
        nextKid,
        splitPins: results[0].pins,
        reason: `DNSSEC resolvers split on manifest_pq (${results.map((r) => `${r.name} AD=true`).join(", ")}); requires a verified signed handover.`,
        results,
        pins: null,
      };
    }
    const names = results.map((r) => r.name).join(" vs ");
    return {
      ok: false,
      splitManifestPq: false,
      manifestPqKids: [],
      standbyKid: null,
      nextKid: null,
      reason: `DNSSEC resolvers disagreed on ${recordName} TXT pins (${names}).`,
      results,
      pins: null,
    };
  }
  return {
    ok: true,
    splitManifestPq: false,
    manifestPqKids: results[0].pins?.cf2Pq?.manifest_pq ? [results[0].pins.cf2Pq.manifest_pq] : [],
    standbyKid: results[0].pins?.cf3Standby?.manifest_pq_standby || null,
    nextKid: results[0].pins?.cf3Next?.manifest_pq_next || null,
    reason: `${results.map((r) => `${r.name} AD=true`).join(", ")}, answers match`,
    results,
    pins: results[0].pins,
  };
}

/**
 * Parse and thumbprint-verify a site's JWKS and role map from facts.json.
 */
export function resolveSiteKeyset(jwks, facts) {
  const v3 = jwks?.sig_policy?.current === SIG_POLICY_V3;
  const roleMap = new Map();
  const pqRoleMap = new Map();
  for (const row of facts?.verification?.keys || []) {
    if (!row || typeof row.role !== "string" || typeof row.kid !== "string") continue;
    if (row.alg === "ML-DSA-65" || row.role.endsWith("_pq")) {
      pqRoleMap.set(row.role.replace(/_pq$/, ""), row.kid);
    } else if ((!row.alg || row.alg === "Ed25519") && !row.role.endsWith("_slh")) {
      roleMap.set(row.role, row.kid);
    }
  }
  for (const row of facts?.verification?.second_keys || []) {
    if (!row || typeof row.role !== "string" || typeof row.kid !== "string") continue;
    if (!row.alg || row.alg === "ML-DSA-65") {
      pqRoleMap.set(row.role.replace(/_pq$/, ""), row.kid);
    }
  }
  if (v3 && Array.isArray(jwks?.pq_keys) && jwks.pq_keys.length === 4 && pqRoleMap.size === 0) {
    PQ_ROLES.forEach((r, i) => pqRoleMap.set(r, jwks.pq_keys[i]?.kid));
  }

  const jwkByKid = new Map();
  let thumbprintsOk = Array.isArray(jwks?.keys) && jwks.keys.length >= (v3 ? 5 : 2);
  for (const jwk of jwks?.keys || []) {
    const raw = b64urlDecode(jwk?.x);
    const computedKid = raw && raw.length === 32 ? ed25519JwkThumbprintFromRaw(raw) : null;
    if (!computedKid || computedKid !== jwk.kid) thumbprintsOk = false;
    else jwkByKid.set(jwk.kid, jwk);
  }

  const pqByKid = new Map();
  let pqThumbprintsOk = !v3 || (Array.isArray(jwks?.pq_keys) && jwks.pq_keys.length === 4);
  for (const pqJwk of Array.isArray(jwks?.pq_keys) ? jwks.pq_keys : []) {
    const raw = pqPublicBytesFromJwk(pqJwk);
    if (!raw) pqThumbprintsOk = false;
    else pqByKid.set(pqJwk.kid, { jwk: pqJwk, pub: raw, kid: pqJwk.kid });
  }

  const manifestJwk = jwkByKid.get(roleMap.get("manifest"));
  const onlineJwk = jwkByKid.get(roleMap.get("online"));
  const edByRole = {
    manifest: manifestJwk,
    online: onlineJwk,
    log: v3 ? jwkByKid.get(roleMap.get("log")) : onlineJwk,
    assets: v3 ? jwkByKid.get(roleMap.get("assets")) : onlineJwk,
    challenge: v3 ? jwkByKid.get(roleMap.get("challenge")) : onlineJwk,
  };
  const pqByRole = {
    manifest: pqByKid.get(pqRoleMap.get("manifest")) || null,
    online: pqByKid.get(pqRoleMap.get("online")) || null,
    log: pqByKid.get(pqRoleMap.get("log")) || null,
    assets: pqByKid.get(pqRoleMap.get("assets")) || null,
  };

  return { v3, thumbprintsOk, pqThumbprintsOk, jwkByKid, pqByKid, edByRole, pqByRole };
}

/**
 * The handover that a site publishes with its manifest, checked against the site's own keys, or null where there is none.
 * A recovery is signed by the standby key, so that one has to be pinned: in DNS, or in this tool.
 */
export async function verifySiteHandover({ manifest, jwks, did, edByRole, pqByRole, standbyKid = null, nextKid = null, mlDsa65Supported = isNativeMlDsa65Supported(), now }) {
  if (!isObject(manifest) || !Object.hasOwn(manifest, "handover")) return null;
  const slhPub = Array.isArray(jwks?.slh_keys) && jwks.slh_keys.length === 1 ? slhPublicBytesFromJwk(jwks.slh_keys[0]) : null;
  return verifyManifestHandover({
    manifest,
    jwks,
    expectedIss: did,
    activeEdKey: edByRole?.manifest ? await importEd25519PublicJwk(edByRole.manifest) : null,
    activeEdKid: edByRole?.manifest?.kid || null,
    activePq: pqByRole?.manifest,
    activeSlh: slhPub ? { pub: slhPub, kid: jwks.slh_keys[0].kid } : null,
    dnsStandbyKid: standbyKid,
    dnsNextKid: nextKid,
    mlDsa65Supported,
    ...(now === undefined ? {} : { now }),
  });
}

/**
 * The same comparison for a command that asks no resolver: with the handover that the site publishes now, and for a
 * recovery with the standby key that is built in.
 */
export async function checkPinnedSiteKeysAt(origin, { jwks, facts, manifest, knownSiteKeys = KNOWN_SITE_KEYS }) {
  const host = normalizeDnsName(new URL(origin).hostname);
  const { v3, edByRole, pqByRole } = resolveSiteKeyset(jwks, facts);
  // A handover is of use only to whoever goes by a key already. For any other host there is none built in.
  const known = Object.hasOwn(knownSiteKeys, host) ? knownSiteKeys[host] : null;
  const handover = known && (await verifySiteHandover({ manifest, jwks, did: `did:web:${host}`, edByRole, pqByRole, standbyKid: known.ml_dsa_65_standby || null }));
  return checkPinnedSiteKeys(host, { v3, jwks, edByRole, pqByRole, knownSiteKeys, handover });
}

/**
 * Compare a site's verified live key IDs against keys built into this version of the tool.
 */
export function checkPinnedSiteKeys(host, { v3, jwks, edByRole, pqByRole, knownSiteKeys = KNOWN_SITE_KEYS, handover = null }) {
  const normalizedHost = normalizeDnsName(host);
  if (!knownSiteKeys || !Object.hasOwn(knownSiteKeys, normalizedHost)) {
    return {
      known: false,
      ok: true,
      host: normalizedHost,
      note: unknownSiteKeysNote(normalizedHost),
    };
  }
  const expected = knownSiteKeys[normalizedHost];
  const hasPinnedSlh = typeof expected?.slh_dsa_sha2_128s?.manifest === "string" && expected.slh_dsa_sha2_128s.manifest.length > 0;
  const keyCount = ED25519_ROLES.length + PQ_ROLES.length + (hasPinnedSlh ? 1 : 0);
  const edOk =
    Boolean(v3) &&
    Array.isArray(jwks?.keys) &&
    jwks.keys.length === ED25519_ROLES.length &&
    ED25519_ROLES.every((role) => edByRole?.[role]?.kid === expected.ed25519[role]);
  const handoverFromPinned = Boolean(
    handover?.ok &&
      handover.from === expected.ml_dsa_65.manifest &&
      handover.to === pqByRole?.manifest?.kid &&
      (handover.purpose === "rotate" ||
        (handover.purpose === "recover" &&
          typeof expected.ml_dsa_65_standby === "string" &&
          expected.ml_dsa_65_standby.length > 0 &&
          handover.standbyKid === expected.ml_dsa_65_standby))
  );
  const handoverMatchesPinned = handoverFromPinned && handover.open === true;
  const otherPqOk =
    Boolean(v3) &&
    Array.isArray(jwks?.pq_keys) &&
    jwks.pq_keys.length === PQ_ROLES.length &&
    PQ_ROLES.every((role) => role === "manifest" || pqByRole?.[role]?.kid === expected.ml_dsa_65[role]);
  const pqOk = otherPqOk && (pqByRole?.manifest?.kid === expected.ml_dsa_65.manifest || handoverMatchesPinned);
  const slhOk =
    !hasPinnedSlh ||
    (Boolean(v3) &&
      Array.isArray(jwks?.slh_keys) &&
      jwks.slh_keys.length === 1 &&
      Boolean(slhPublicBytesFromJwk(jwks.slh_keys[0])) &&
      jwks.slh_keys[0].kid === expected.slh_dsa_sha2_128s.manifest);

  if (edOk && pqOk && slhOk) {
    const transitioned = pqByRole?.manifest?.kid !== expected.ml_dsa_65.manifest && handoverMatchesPinned;
    return {
      known: true,
      ok: true,
      host: normalizedHost,
      keyCount,
      transitioned,
      detail: transitioned
        ? `signed ${handover.purpose} handover verified from pinned manifest_pq ${handover.from.slice(0, 10)}... -> ${handover.to.slice(0, 10)}...`
        : hasPinnedSlh
          ? "all 10 live key IDs match (5 Ed25519 + 4 ML-DSA-65 + 1 SLH-DSA-SHA2-128s)"
          : "all 9 live key IDs match (5 Ed25519 + 4 ML-DSA-65)",
    };
  }
  return {
    known: true,
    ok: false,
    host: normalizedHost,
    keyCount,
    // Every other key is the one it knows, and the handover is a good one from the key it knows. So only its window is over.
    detail: edOk && otherPqOk && slhOk && handoverFromPinned && handover.open === false
      ? `${handoverOverError(handover, "This version")}. Look for a newer version of this tool.`
      : UNKNOWN_KEYS_ERROR,
  };
}

/** Check the public statements of the separate manifest key, without any network or challenge work. */
export function checkSlhMetadata(jwks, options = {}) {
  const { facts, didDoc, inventory } = isObject(options) ? options : {};
  if (!isObject(jwks)) return { factsOk: false, didOk: false, inventoryOk: false };
  const hasSlh = Object.hasOwn(jwks, "slh_keys");
  const kid = jwks.slh_keys?.[0]?.kid;
  const third = facts?.verification?.third_keys;
  const listed = inventory?.keys?.published;
  return {
    factsOk: !hasSlh || (typeof kid === "string" && Array.isArray(third) && third.length === 1 &&
      third[0]?.role === "manifest" && third[0]?.alg === SLH_ALG && third[0]?.kid === kid),
    didOk: Array.isArray(didDoc?.verificationMethod) && !didDoc.verificationMethod.some((vm) =>
      vm?.publicKeyJwk?.alg === SLH_ALG || (typeof kid === "string" && vm?.publicKeyJwk?.kid === kid)),
    inventoryOk: !hasSlh || (typeof kid === "string" && Number.isSafeInteger(inventory?.inventory) && inventory.inventory >= 10 &&
      Array.isArray(inventory.algorithms) && inventory.algorithms.some((a) => a?.id === "slh-dsa-sha2-128s@1" && a.status === "in_use") &&
      Array.isArray(listed) && listed.filter((k) => k?.algorithm === "slh-dsa-sha2-128s@1").length === 1 &&
      listed.some((k) => k?.algorithm === "slh-dsa-sha2-128s@1" && k.role === "manifest" && k.kid === kid)),
  };
}

/**
 * Every check of a site. A document that cannot be read, or lacks a field, ends the run: that is one more failed check,
 * with the name of the document and the field, after those that were done before it.
 */
export async function verifySite(rawOrigin = "https://candlefish.ai", options = {}) {
  const checks = [];
  const notes = [];
  try {
    return await runChecks(rawOrigin, options, checks, notes);
  } catch (err) {
    checks.push({ name: "Every document can be read and has the form it should", ok: false, detail: String(err?.message || err).slice(0, 400) });
    return { ok: false, origin: typeof rawOrigin === "string" ? rawOrigin.replace(/\/+$/, "") : String(rawOrigin), checks, notes };
  }
}

async function runChecks(
  rawOrigin,
  {
    skipDns = false,
    skipRekor = false,
    fullAssets = false,
    fetchImpl = globalThis.fetch,
    dohResolvers = DEFAULT_DOH_RESOLVERS,
    mlDsa65Supported = isNativeMlDsa65Supported(),
    knownSiteKeys = KNOWN_SITE_KEYS,
    releaseDocumentSince = RELEASE_DOCUMENT_SINCE,
    rekorPublicKeyPem = null,
  },
  checks,
  notes
) {
  const origin = rawOrigin.replace(/\/+$/, "");
  const host = normalizeDnsName(new URL(origin).hostname);
  const did = `did:web:${host}`;
  /** What one of the site's tools answers. If it says ok, it has the fields that are worked with here. */
  const ask = async (name, args, fields) => {
    const answer = (await callMcp(origin, "tools/call", { name, arguments: args }, fetchImpl))?.structuredContent;
    return answer?.ok ? wellFormed(`the answer of ${name}`, answer, fields) : answer;
  };
  const record = (name, ok, detail = "") => {
    checks.push({ name, ok: Boolean(ok), detail });
    return Boolean(ok);
  };
  const note = (text) => {
    notes.push(text);
  };

  // 1. Keys: JWKS, DID, key roles from facts.json.
  const [{ json: jwks }, { json: didDoc }, { json: facts }] = await Promise.all([
    fetchJson(`${origin}/.well-known/jwks.json`, {}, fetchImpl),
    fetchJson(`${origin}/.well-known/did.json`, {}, fetchImpl),
    fetchJson(`${origin}/facts.json`, {}, fetchImpl),
  ]);
  wellFormed("/.well-known/jwks.json", jwks, { keys: listOf(isObject), pq_keys: orAbsent(listOf(isObject)), sig_policy: orAbsent(isObject) });
  wellFormed("/.well-known/did.json", didDoc, { id: isText, verificationMethod: listOf(isObject) });
  wellFormed("/facts.json", facts, { "verification.keys": listOf(isObject), "verification.second_keys": orAbsent(listOf(isObject)) });

  const { v3, thumbprintsOk, pqThumbprintsOk, edByRole, pqByRole } = resolveSiteKeyset(jwks, facts);
  const { manifest: manifestJwk, online: onlineJwk, log: logJwk, assets: assetsJwk, challenge: challengeJwk } = edByRole;
  const { manifest: manifestPq, online: onlinePq, log: logPq, assets: assetsPq } = pqByRole;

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
      ? "5 Ed25519 + 4 ML-DSA-65"
      : manifestJwk && onlineJwk
        ? `manifest=${manifestJwk.kid.slice(0, 12)}... online=${onlineJwk.kid.slice(0, 12)}...`
        : "missing keys"
  );

  const hoKeys = validateJwksHandoverKeys(jwks);
  if (isObject(jwks) && (Object.hasOwn(jwks, "standby_keys") || Object.hasOwn(jwks, "retired_keys"))) {
    record(
      "JWKS standby_keys and retired_keys thumbprints and disjointness",
      hoKeys.ok,
      hoKeys.ok ? `standby=${hoKeys.standbyByKid.size} retired=${hoKeys.retiredByKid.size}` : hoKeys.error
    );
  }

  if (v3) {
    record(
      "Native FIPS-204 ML-DSA-65 verifier available",
      mlDsa65Supported,
      mlDsa65Supported
        ? `Node ${process.versions.node} / OpenSSL ${process.versions.openssl || "unknown"}`
        : `${ML_DSA_65_UNAVAILABLE_REASON} Refusing to pass ML-DSA-65 signatures unchecked.`
    );
  }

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
  const didExcludesStandbyRetired = [...hoKeys.standbyByKid.keys(), ...hoKeys.retiredByKid.keys()].every((kid) => !didMethodsByKid.has(kid));
  record(
    "DID document agrees with JWKS (kid and Ed25519 x key material)",
    didDoc.id === did && requiredEdJwks.every(didMatchesJwk) && didExcludesStandbyRetired &&
      checkSlhMetadata(jwks, { didDoc }).didOk,
    didDoc.id
  );

  const hasSlh = Object.hasOwn(jwks, "slh_keys");
  if (hasSlh) {
    const slhFactsOk = checkSlhMetadata(jwks, { facts }).factsOk;
    const slhKid = jwks.slh_keys?.[0]?.kid;
    record(
      "Facts bind the separate manifest SLH key",
      slhFactsOk,
      slhFactsOk
        ? `manifest_slh=${slhKid.slice(0, 12)}...`
        : "verification.third_keys must name the published manifest key"
    );
  }

  let dnsPins = null;
  let dnssecRes = null;
  if (!skipDns) {
    const dnsName = `_candlefish-keys.${host}`;
    dnssecRes = await resolveDnssecPins(dnsName, { fetchImpl, resolvers: dohResolvers });
  }
  const activeDnsPins = dnssecRes ? (dnssecRes.ok ? dnssecRes.pins : dnssecRes.splitManifestPq ? dnssecRes.splitPins : null) : null;
  const dnsStandbyKid = dnssecRes ? dnssecRes.standbyKid ?? activeDnsPins?.cf3Standby?.manifest_pq_standby ?? null : null;
  const dnsNextKid = dnssecRes ? dnssecRes.nextKid ?? null : null;

  // Fetch /manifest.json before finalizing DNS / built-in pin checks so a valid signed handover
  // can authenticate zero-gap manifest_pq transition. If /manifest.json fails to load or validate,
  // still record the built-in pin and DNSSEC checks before surfacing the fetch error.
  let manifest = null;
  let manifestErr = null;
  try {
    const fetchedManifest = await fetchJson(`${origin}/manifest.json`, {}, fetchImpl);
    manifest = fetchedManifest.json;
    wellFormed("/manifest.json", manifest, { root: isDigest, size: isCount, entries: listOf(isListedFile), sth: isText, history: listOf(isText) });
  } catch (err) {
    manifestErr = err;
  }

  const handoverRes = manifestErr
    ? null
    : await verifySiteHandover({ manifest, jwks, did, edByRole, pqByRole, standbyKid: dnsStandbyKid, nextKid: dnsNextKid, mlDsa65Supported });
  /** A good handover takes whoever asks from the old key to the new one, as long as its window is open. */
  const handoverFrom = handoverRes?.ok && handoverRes.open ? handoverRes.from : null;
  if (handoverRes) {
    record(
      "Manifest signed key handover verifies (statement, window, and co-signatures)",
      handoverRes.ok,
      handoverRes.ok
        ? `${handoverRes.purpose} ${handoverRes.from.slice(0, 10)}... -> ${handoverRes.to.slice(0, 10)}..., ${handoverRes.open ? "until" : "ended"} ${new Date(handoverRes.not_after * 1000).toISOString().slice(0, 16)}Z`
        : handoverRes.reason || handoverRes.error
    );
  }

  const pinCheck = checkPinnedSiteKeys(host, { v3, jwks, edByRole, pqByRole, knownSiteKeys, handover: handoverRes });
  if (pinCheck.known) {
    record(`Pinned keys built into this tool for ${pinCheck.host} (${pinCheck.keyCount} key IDs)`, pinCheck.ok, pinCheck.detail);
    if (pinCheck.transitioned) {
      note(`Signed ${handoverRes.purpose} handover verified from built-in manifest_pq ${handoverRes.from} to ${handoverRes.to}.`);
    }
  } else {
    note(pinCheck.note);
  }

  if (!skipDns && dnssecRes) {
    const dnsName = `_candlefish-keys.${host}`;
    const splitVerified = Boolean(
      dnssecRes.splitManifestPq &&
        handoverFrom &&
        dnssecRes.manifestPqKids.length > 0 &&
        dnssecRes.manifestPqKids.every((kid) => kid === handoverFrom || kid === handoverRes.to)
    );
    // The window is over, and DNS is still with the old key, or one resolver is while the other has the new one. That is said in
    // words, because it is the one thing to change then. Whatever else is wrong with an answer keeps its own reason.
    const dnsIsLate = Boolean(
      handoverRes?.ok &&
        !handoverRes.open &&
        (dnssecRes.ok || dnssecRes.splitManifestPq) &&
        dnssecRes.manifestPqKids.includes(handoverRes.from) &&
        dnssecRes.manifestPqKids.every((kid) => kid === handoverRes.from || kid === handoverRes.to)
    );
    const dnssecOk = Boolean(dnssecRes.ok || splitVerified);
    record(
      `DNSSEC validation for ${dnsName} (two resolvers)`,
      dnssecOk,
      splitVerified
        ? `${dnssecRes.results.map((r) => `${r.name} AD=true`).join(", ")}, split on manifest_pq verified by signed handover`
        : dnsIsLate && !dnssecOk
          ? handoverOverError(handoverRes, "One resolver")
          : dnssecRes.reason
    );
    if (dnssecOk && activeDnsPins) {
      dnsPins = activeDnsPins;
      const cf1Ok = Boolean(
        dnsPins.cf1 &&
          manifestJwk &&
          onlineJwk &&
          dnsPins.cf1.manifest === manifestJwk.kid &&
          dnsPins.cf1.online === onlineJwk.kid
      );
      record(
        "DNS TXT _candlefish-keys pin (v=cf1)",
        cf1Ok,
        dnsPins.cf1
          ? `manifest=${dnsPins.cf1.manifest.slice(0, 12)}... online=${dnsPins.cf1.online.slice(0, 12)}...`
          : "no v=cf1 TXT record"
      );
      if (v3) {
        const manifestPqMatchesDns = Boolean(
          manifestPq &&
            dnssecRes.manifestPqKids.length > 0 &&
            dnssecRes.manifestPqKids.every((kid) =>
              kid === manifestPq.kid || (handoverFrom !== null && kid === handoverFrom && manifestPq.kid === handoverRes.to)
            )
        );
        const standbyPinOk = !dnsStandbyKid || hoKeys.standbyByKid.has(dnsStandbyKid);
        // v=cf3-next may be pre-announced before the handover manifest goes live (disjoint from
        // active, standby, and retired keys) or published alongside a matching handover.
        const knownKidsSet = new Set([
          ...[manifestJwk, onlineJwk, logJwk, assetsJwk, challengeJwk].map((k) => k?.kid).filter(Boolean),
          ...[manifestPq, onlinePq, logPq, assetsPq].map((k) => k?.kid).filter(Boolean),
          ...(Array.isArray(jwks.slh_keys) ? jwks.slh_keys.map((k) => k?.kid).filter(Boolean) : []),
          ...hoKeys.standbyByKid.keys(),
          ...hoKeys.retiredByKid.keys(),
        ]);
        const nextPinOk = !dnsNextKid
          ? true
          : handoverRes
            ? Boolean(handoverRes.ok && dnsNextKid === handoverRes.to)
            : !knownKidsSet.has(dnsNextKid);
        const cf2PqOk = Boolean(
          dnsPins.cf2Pq &&
            manifestPqMatchesDns &&
            standbyPinOk &&
            nextPinOk &&
            onlinePq &&
            logPq &&
            assetsPq &&
            dnsPins.cf2Pq.online_pq === onlinePq.kid &&
            dnsPins.cf2Pq.log_pq === logPq.kid &&
            dnsPins.cf2Pq.assets_pq === assetsPq.kid
        );
        const cf2RolesOk = Boolean(
          dnsPins.cf2Roles &&
            logJwk &&
            assetsJwk &&
            challengeJwk &&
            dnsPins.cf2Roles.log === logJwk.kid &&
            dnsPins.cf2Roles.assets === assetsJwk.kid &&
            dnsPins.cf2Roles.challenge === challengeJwk.kid
        );
        record(
          "DNS TXT _candlefish-keys post-quantum pins (v=cf2-pq) and separated role pins (v=cf2-roles)",
          cf2PqOk && cf2RolesOk,
          cf2PqOk && cf2RolesOk
            ? `manifest_pq=${dnsPins.cf2Pq.manifest_pq.slice(0, 12)}... log=${dnsPins.cf2Roles.log.slice(0, 12)}...${handoverFrom ? " (handover)" : dnsNextKid && !handoverRes ? " (cf3-next pre-announced)" : ""}`
            : dnsIsLate
              ? handoverOverError(handoverRes, "DNS")
              : `cf2-pq=${Boolean(dnsPins.cf2Pq)} cf2-roles=${Boolean(dnsPins.cf2Roles)}`
        );
      }
    }
  }

  if (manifestErr) throw manifestErr;

  if (!manifestJwk || !onlineJwk || !logJwk || !assetsJwk || !challengeJwk) {
    return { ok: false, origin, checks, notes };
  }

  const [manifestKey, onlineKey, logKey, assetsKey, challengeKey] = await Promise.all([
    importEd25519PublicJwk(manifestJwk),
    importEd25519PublicJwk(onlineJwk),
    importEd25519PublicJwk(logJwk),
    importEd25519PublicJwk(assetsJwk),
    importEd25519PublicJwk(challengeJwk),
  ]);

  // 2. Offline Merkle manifest, STH (+ sth_pq under cf-sig-v3), history chain, live document digests, and RFC 9162 proofs.
  let sth = null;
  let sthPqOk = true;
  let sthHyb = null;
  if (v3) {
    sthHyb = await verifyHybridJws({
      typ: "cf-sth+jwt",
      classical: manifest.sth,
      pq: manifest.sth_pq,
      edKey: manifestKey,
      edKid: manifestJwk.kid,
      pqPubBytes: manifestPq?.pub,
      pqKid: manifestPq?.kid,
      requirePolicy: SIG_POLICY_V3,
      mlDsa65Supported,
    });
    sth = sthHyb.ok ? sthHyb.claims : null;
    sthPqOk = sthHyb.ok;
  } else {
    sth = await verifyCompactJws(manifestKey, makeProtectedHeaderB64u("cf-sth+jwt", manifestJwk.kid), manifest.sth);
  }
  const slhResult = verifyManifestSlh(manifest, jwks, { dnsKid: dnsPins?.cf3Slh?.manifest_slh });
  const sthWrongKey = await verifyCompactJws(onlineKey, makeProtectedHeaderB64u("cf-sth+jwt", onlineJwk.kid), manifest.sth);
  const sthOk = Boolean(
    sth &&
      sthPqOk &&
      slhResult.ok &&
      !sthWrongKey &&
      sth.iss === did &&
      sth.root === manifest.root &&
      sth.size === manifest.size
  );
  const sthDetail =
    sthHyb?.error === "ml_dsa_65_unavailable"
      ? sthHyb.reason || ML_DSA_65_UNAVAILABLE_REASON
      : !slhResult.ok
        ? slhResult.reason || slhResult.error
        : `size=${manifest.size} root=${manifest.root?.slice(0, 16)}...${slhResult.verifiedMath ? " SLH-DSA-SHA2-128s verified" : ""}`;
  record(
    v3
      ? "Manifest STH verifies under offline manifest Ed25519 + ML-DSA-65 keys only (cf-sig-v3)"
      : "Manifest STH verifies under offline manifest key only",
    sthOk,
    sthDetail
  );

  // Every head says when it was signed, and none is older than the one before it.
  let historyFault = sth && !isCount(sth.iat) ? "the present head has no proper time of signing" : "";
  let prevIat = 0;
  for (const oldSth of manifest.history || []) {
    const claims = await verifyCompactJws(manifestKey, null, oldSth, {
      acceptLegacyEdDSA: true,
      kid: manifestJwk.kid,
      typ: "cf-sth+jwt",
    });
    const which = `earlier head ${manifest.history.indexOf(oldSth) + 1}`;
    if (!claims) historyFault ||= `${which} has no good signature by the manifest key`;
    else if (claims.iss !== did) historyFault ||= `${which} is another site's`;
    else if (!isCount(claims.iat)) historyFault ||= `${which} has no proper time of signing`;
    else if (claims.iat < prevIat || (sth && claims.iat > sth.iat)) historyFault ||= `${which} is out of order`;
    if (historyFault) break;
    prevIat = claims.iat;
  }
  record("Manifest STH history chain", !historyFault, historyFault || `${manifest.history.length} prior heads`);

  const leafHashes = [];
  const docBytesByIndex = new Map();
  const docMatchedByIndex = new Map();
  let docsMatched = 0;
  let docsKept = 0;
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
    const { bytes, headers } = await fetchBytes(`${origin}${entry.path}`, {}, fetchImpl, Math.min(Math.max(entry.len, 1024) * 2, MAX_DOCUMENT_BYTES));
    docsKept += bytes.length;
    if (docsKept > MAX_DOCUMENTS_BYTES) throw new Error(`the documents of /manifest.json are longer than ${MAX_DOCUMENTS_BYTES} bytes together`);
    const digestBytes = sha256(bytes);
    const digest = bytesToHex(digestBytes);
    const etag = (headers.get("etag") || "").replace(/^W\//, "");
    const contentType = (headers.get("content-type") || "").trim();
    const entryMatched =
      digest === entry.sha256 &&
      bytes.length === entry.len &&
      etag === `"${entry.sha256}"` &&
      digestFieldsAgree(headers, digestBytes) &&
      contentType === entry.type;
    if (entryMatched) {
      docsMatched++;
    }
    docMatchedByIndex.set(i, entryMatched);
    docBytesByIndex.set(i, bytes);
    leafHashes.push(merkleLeafHash(utf8Bytes(canonicalJson(entry))));
  }
  const rebuiltRoot = bytesToHex(merkleTreeHead(leafHashes));
  record(
    "All manifest documents match byte length, SHA-256, ETag, digest fields, Content-Type, order, and Merkle root",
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
  const mcpProof = await ask("manifest_proof", { path: "/facts.json" }, { index: isCount, size: isCount, audit_path: listOf(isDigest) });
  const mcpProofOk =
    Boolean(mcpProof?.ok) &&
    mcpProof.size === manifest.size &&
    manifest.entries[mcpProof.index]?.path === "/facts.json" &&
    verifyMerkleInclusion(
      leafHashes[mcpProof.index],
      mcpProof.index,
      mcpProof.size,
      mcpProof.audit_path.map(hexToBytes),
      rootBytes
    );
  record("RFC 9162 inclusion proofs (all leaves + MCP manifest_proof)", allLocalProofsOk && mcpProofOk, `${leafHashes.length} leaves`);

  // 3. Page assets statement (/assets.json), dual-signed under dedicated assets role on cf-sig-v3.
  const { json: assets } = await fetchJson(`${origin}/assets.json`, {}, fetchImpl);
  wellFormed("/assets.json", assets, { entries: listOf(isListedFile), digest: isDigest, statement: isText });
  let assetClaims = null;
  let assetHyb = null;
  let assetCrossRoleRejected = true;
  if (v3) {
    assetHyb = await verifyHybridJws({
      typ: "cf-assets+jwt",
      classical: assets.statement,
      pq: assets.statement_pq,
      edKey: assetsKey,
      edKid: assetsJwk.kid,
      pqPubBytes: assetsPq?.pub,
      pqKid: assetsPq?.kid,
      requirePolicy: SIG_POLICY_V3,
      mlDsa65Supported,
    });
    assetClaims = assetHyb.ok ? assetHyb.claims : null;
    assetCrossRoleRejected =
      (await verifyCompactJws(onlineKey, makeProtectedHeaderB64u("cf-assets+jwt", onlineJwk.kid), assets.statement)) === null;
  } else {
    assetClaims = await verifyCompactJws(assetsKey, makeProtectedHeaderB64u("cf-assets+jwt", assetsJwk.kid), assets.statement);
  }
  const recomputedAssetsDigest = sha256Hex(utf8Bytes(canonicalJson(assets.entries || [])));

  const assetEntries = Array.isArray(assets.entries) ? assets.entries : [];
  const hasAssetEntriesArray = Array.isArray(assets.entries);
  let assetBytesOk = 0;
  let fullHashed = 0;
  let rangeChecked = 0;
  const assetFaults = [];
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
      const bytes = await readAtMost(res, end + 1, entry.path);
      if (etag === `"${entry.sha256}"` && contentRange === `bytes 0-${end}/${entry.len}` && bytes.length === end + 1) {
        return "range";
      }
      return null;
    }
    const got = await fetchDigest(`${origin}${entry.path}`, fetchImpl, Math.min(entry.len, MAX_FILE_BYTES));
    return got.sha256 === entry.sha256 && got.len === entry.len ? "full" : null;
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
        } else {
          assetFaults.push(`${entry.path} is not the file that is listed`);
        }
      } catch (err) {
        assetFaults.push(`${entry.path}: ${String(err?.message || err).slice(0, 160)}`);
      }
    }
  });
  await Promise.all(workers);

  record(
    v3
      ? "Page asset statement (/assets.json) verifies under dedicated assets Ed25519 + ML-DSA-65 keys"
      : "Page asset statement (/assets.json) and live asset digests",
    Boolean(
      hasAssetEntriesArray &&
        assetClaims &&
        assetCrossRoleRejected &&
        assetClaims.iss === did &&
        assetClaims.digest === assets.digest &&
        (assetClaims.count === undefined || assetClaims.count === assetEntries.length) &&
        recomputedAssetsDigest === assets.digest &&
        assetBytesOk === assetEntries.length
    ),
    assetHyb?.error === "ml_dsa_65_unavailable"
      ? assetHyb.reason || ML_DSA_65_UNAVAILABLE_REASON
      : `${assetBytesOk}/${assetEntries.length} assets (${fullHashed} full SHA-256${rangeChecked ? `, ${rangeChecked} ranged .m4s` : ""})${assetFaults.length ? `. ${assetFaults.sort().slice(0, 3).join("; ")}${assetFaults.length > 3 ? `; and ${assetFaults.length - 3} more` : ""}` : ""}`
  );

  // Offline release binding: when /manifest.json lists /release.json, its files.digest and files.count must match /assets.json.
  const releaseIndexes = [];
  for (let i = 0; i < (manifest.entries || []).length; i++) {
    if (manifest.entries[i]?.path === "/release.json") releaseIndexes.push(i);
  }
  if (releaseIndexes.length === 0 && Object.hasOwn(releaseDocumentSince, host)) {
    record("Offline release binding (/release.json matches /assets.json)", false, releaseMissingError(releaseDocumentSince[host]));
  } else if (releaseIndexes.length === 0) {
    note(NO_RELEASE_DOCUMENT_NOTE);
  } else {
    let releaseDoc = null;
    if (releaseIndexes.length === 1) {
      const releaseBytes = docBytesByIndex.get(releaseIndexes[0]);
      if (releaseBytes) {
        try {
          releaseDoc = JSON.parse(utf8Decode(releaseBytes));
        } catch {
          releaseDoc = null;
        }
      }
    }
    const releaseFiles =
      releaseDoc &&
      typeof releaseDoc === "object" &&
      !Array.isArray(releaseDoc) &&
      releaseDoc.files &&
      typeof releaseDoc.files === "object" &&
      !Array.isArray(releaseDoc.files)
        ? releaseDoc.files
        : null;
    const releaseEntryOk =
      releaseIndexes.length === 1 &&
      docMatchedByIndex.get(releaseIndexes[0]) === true &&
      rebuiltRoot === manifest.root;
    const releaseIssuerOk = Boolean(releaseDoc && (releaseDoc.issuer === undefined || releaseDoc.issuer === did));
    const releaseDigestOk = Boolean(
      releaseFiles &&
        typeof releaseFiles.digest === "string" &&
        /^[0-9a-f]{64}$/.test(releaseFiles.digest) &&
        releaseFiles.digest === recomputedAssetsDigest &&
        releaseFiles.digest === assets.digest &&
        (!assetClaims || assetClaims.digest === releaseFiles.digest)
    );
    const releaseCountOk = Boolean(
      hasAssetEntriesArray &&
        releaseFiles &&
        Number.isSafeInteger(releaseFiles.count) &&
        releaseFiles.count === assetEntries.length &&
        (!assetClaims || assetClaims.count === undefined || assetClaims.count === releaseFiles.count)
    );
    const releaseOk = Boolean(releaseEntryOk && releaseIssuerOk && releaseDigestOk && releaseCountOk);
    record(
      "Offline release binding (/release.json matches /assets.json)",
      releaseOk,
      releaseOk
        ? `count=${releaseFiles.count} digest=${releaseFiles.digest.slice(0, 16)}...`
        : RELEASE_MISMATCH_ERROR
    );
  }

  // 4. Transparency anchor (/anchor.json) + companion ML-DSA-65 PAE signatures + live Sigstore Rekor proof.
  const { json: anchor } = await fetchJson(`${origin}/anchor.json`, {}, fetchImpl);
  wellFormed("/anchor.json", anchor, {
    "manifest_anchor.envelope.payload": isText,
    "sounding_log_anchor.envelope.payload": isText,
  });
  const mBlock = anchor.manifest_anchor;
  const mDsse = await verifyDsseEnvelope(manifestKey, MANIFEST_ANCHOR_PAYLOAD_TYPE, mBlock?.envelope);
  const mDsseWrongKey = await verifyDsseEnvelope(onlineKey, MANIFEST_ANCHOR_PAYLOAD_TYPE, mBlock?.envelope);
  const expectedManifestPemB64 = b64Encode(utf8Bytes(ed25519RawToSpkiPem(b64urlDecode(manifestJwk.x))));
  const mPqRes =
    v3 && manifestPq && mBlock?.pq_signature?.kid === manifestPq.kid
      ? verifyDssePq(manifestPq.pub, MANIFEST_ANCHOR_PAYLOAD_TYPE, mBlock.envelope, mBlock.pq_signature.sig, {
          mlDsa65Supported,
        })
      : null;
  const mPqOk = !v3 || Boolean(mPqRes?.ok);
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
    mPqRes?.error === "ml_dsa_65_unavailable"
      ? mPqRes.reason || ML_DSA_65_UNAVAILABLE_REASON
      : mBlock?.envelope_sha256?.slice(0, 16) + "..."
  );

  /** What Rekor has under an envelope's hash: null for nothing, else its entry with every proof checked. A bad proof throws. */
  const atRekor = async (block) => {
    const { json: uuids } = await fetchJson(
      `${REKOR_ORIGIN}/api/v1/index/retrieve`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ hash: `sha256:${block.envelope_sha256}` }),
      },
      fetchImpl
    );
    if (!listOf(isText)(uuids)) throw new Error("Rekor's answer is not a list of entries");
    if (uuids.length === 0) return null;
    const { json: entryMap } = await fetchJson(
      `${REKOR_ORIGIN}/api/v1/log/entries/${encodeURIComponent(uuids[0])}`,
      { headers: { Accept: "application/json" } },
      fetchImpl
    );
    const [, entry] = Object.entries(entryMap || {})[0] || [];
    return verifyRekorEntry(entry, {
      expectedEnvelopeSha256: block.envelope_sha256,
      expectedPayloadSha256: block.payload_sha256,
      expectedVerifierPemB64: block.verifier_pem_b64,
      ...(rekorPublicKeyPem ? { rekorPublicKeyPem } : {}),
    });
  };
  if (!skipRekor && mBlockOk) {
    const name = "Sigstore Rekor manifest SET, checkpoint, and RFC 9162 inclusion proof";
    try {
      const found = await atRekor(mBlock);
      record(name, found, found ? `logIndex=${found.logIndex} treeSize=${found.treeSize}` : NO_REKOR_ENTRY_ERROR);
    } catch (err) {
      record(name, false, err.message);
    }
  }

  // 5. Public append-only Sounding/Descent log (/soundings.json), sounding_log_anchor DSSE, inclusion, and consistency proofs.
  // The log can take an entry between two questions. The head we ask a proof of has to be the one that is signed here.
  let log = null;
  let headRes = null;
  for (let tries = 0; tries < 3; tries++) {
    ({ json: log } = await fetchJson(`${origin}/soundings.json`, { cache: "no-store" }, fetchImpl));
    wellFormed("/soundings.json", log, { size: isCount, root: isDigest, checkpoint: isText });
    headRes =
      log.size > 0
        ? await ask("soundings_head", { since_size: Math.floor(log.size / 2) }, {
            size: isCount,
            root: isDigest,
            "consistency.first_root": isDigest,
            "consistency.consistency_path": listOf(isDigest),
          })
        : null;
    if (!headRes || headRes.size === log.size) break;
  }
  let logCp = null;
  let logHyb = null;
  let logCrossRoleRejected = true;
  if (v3) {
    logHyb = await verifyHybridJws({
      typ: "cf-log+jwt",
      classical: log.checkpoint,
      pq: log.checkpoint_pq,
      edKey: logKey,
      edKid: logJwk.kid,
      pqPubBytes: logPq?.pub,
      pqKid: logPq?.kid,
      requirePolicy: SIG_POLICY_V3,
      mlDsa65Supported,
    });
    logCp = logHyb.ok ? logHyb.claims : null;
    logCrossRoleRejected =
      (await verifyCompactJws(onlineKey, makeProtectedHeaderB64u("cf-log+jwt", onlineJwk.kid), log.checkpoint)) === null;
  } else {
    logCp = await verifyCompactJws(logKey, makeProtectedHeaderB64u("cf-log+jwt", logJwk.kid), log.checkpoint);
  }
  let logProofOk = Boolean(logCp && logCrossRoleRejected && logCp.iss === did && logCp.size === log.size && logCp.root === log.root);
  let consistencyDetail = `size=${log.size}`;
  if (logProofOk && log.size > 0) {
    const sinceSize = Math.floor(log.size / 2);
    const [proofRes, prefixEntriesRes] = await Promise.all([
      ask("soundings_proof", { index: log.size - 1, size: log.size }, { index: isCount, size: isCount, entry: isObject, audit_path: listOf(isDigest) }),
      sinceSize > 0
        ? ask("soundings_entries", { start: 0, count: Math.min(sinceSize, 50) }, { entries: listOf(isObject) })
        : Promise.resolve(null),
    ]);
    const leaf = proofRes?.ok ? merkleLeafHash(utf8Bytes(canonicalJson(proofRes.entry))) : null;
    const incOk =
      Boolean(leaf) &&
      proofRes.index === log.size - 1 &&
      proofRes.size === log.size &&
      verifyMerkleInclusion(
        leaf,
        proofRes.index,
        proofRes.size,
        proofRes.audit_path.map(hexToBytes),
        hexToBytes(log.root)
      );
    let prefixRootOk = true;
    if (sinceSize > 0 && sinceSize <= 50) {
      const pEntries = prefixEntriesRes?.ok ? prefixEntriesRes.entries : [];
      const rebuiltPrefix =
        pEntries.length === sinceSize
          ? bytesToHex(merkleTreeHead(pEntries.map((e) => merkleLeafHash(utf8Bytes(canonicalJson(e))))))
          : null;
      prefixRootOk = Boolean(rebuiltPrefix && rebuiltPrefix === headRes?.consistency?.first_root);
    }
    const consPath = (headRes?.consistency?.consistency_path || []).map(hexToBytes);
    const consOk =
      Boolean(headRes?.ok && headRes.consistency) &&
      headRes.size === log.size &&
      headRes.root === log.root &&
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
    logHyb?.error === "ml_dsa_65_unavailable" ? logHyb.reason || ML_DSA_65_UNAVAILABLE_REASON : consistencyDetail
  );

  // Verify /anchor.json sounding_log_anchor DSSE under dedicated log key (+ companion ML-DSA-65 PAE on v3).
  const lBlock = anchor.sounding_log_anchor;
  const lDsse = lBlock?.envelope ? await verifyDsseEnvelope(logKey, LOG_ANCHOR_PAYLOAD_TYPE, lBlock.envelope) : null;
  const lDsseWrongKey = lBlock?.envelope
    ? (await verifyDsseEnvelope(manifestKey, LOG_ANCHOR_PAYLOAD_TYPE, lBlock.envelope)) ||
      (v3 ? await verifyDsseEnvelope(onlineKey, LOG_ANCHOR_PAYLOAD_TYPE, lBlock.envelope) : null)
    : null;
  const expectedLogPemB64 = b64Encode(utf8Bytes(ed25519RawToSpkiPem(b64urlDecode(logJwk.x))));
  const lPqRes =
    v3 && logPq && lBlock?.pq_signature?.kid === logPq.kid
      ? verifyDssePq(logPq.pub, LOG_ANCHOR_PAYLOAD_TYPE, lBlock.envelope, lBlock.pq_signature.sig, {
          mlDsa65Supported,
        })
      : null;
  const lPqOk = !v3 || Boolean(lPqRes?.ok);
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
    lPqRes?.error === "ml_dsa_65_unavailable"
      ? lPqRes.reason || ML_DSA_65_UNAVAILABLE_REASON
      : lDsse
        ? `size=${lDsse.size} ${lBlock?.envelope_sha256?.slice(0, 16)}...`
        : "missing or invalid"
  );
  // The site sends the log's head to Rekor at each release, and the log grows in between. So nothing there is a note, not a fault.
  if (!skipRekor && lBlockOk) {
    const name = "Sigstore Rekor sounding log SET, checkpoint, and RFC 9162 inclusion proof";
    try {
      const found = await atRekor(lBlock);
      if (found) record(name, true, `logIndex=${found.logIndex} treeSize=${found.treeSize}`);
      else note(LOG_HEAD_NOT_AT_REKOR_NOTE);
    } catch (err) {
      record(name, false, err.message);
    }
  }

  // 6. On cf-sig-v3: verify stateless presentation_challenge nonce under dedicated challenge key, and the inventory. Its HMAC tag is for the server: only the server has that key.
  if (v3) {
    const chRes = await ask("presentation_challenge", { purpose: "descent_begin" }, { purpose: isText, nonce: isText, challenge_token: isText });
    const chClaims = chRes?.ok
      ? await verifyCompactJws(challengeKey, makeProtectedHeaderB64u("cf-nonce+jwt", challengeJwk.kid), chRes.challenge_token)
      : null;
    const seconds = Math.floor(Date.now() / 1000);
    const chFault = !chRes?.ok
      ? String(chRes?.error || "no challenge came")
      : !chClaims
        ? "its signature is not by the challenge key"
        : chClaims.iss !== did
          ? "it names another issuer"
          : chRes.purpose !== "descent_begin" || chClaims.aud !== `${origin}/mcp#descent_begin`
            ? "it is for another purpose or another site"
            : chClaims.n !== chRes.nonce || b64urlDecode(chClaims.n)?.length !== 16
              ? "its nonce is not 16 bytes, or not the one it came with"
              : b64urlDecode(chClaims.mac)?.length !== 32
                ? "its MAC is not 32 bytes"
                : !(Number.isInteger(chClaims.iat) && Number.isInteger(chClaims.exp) && chClaims.exp - chClaims.iat > 0 && chClaims.exp - chClaims.iat <= 600)
                  ? "it has no proper lifetime"
                  : chClaims.iat > seconds + CLOCK_TOLERANCE_S || chClaims.exp < seconds - CLOCK_TOLERANCE_S
                    ? "it is not of now (or this machine's clock is more than five minutes off)"
                    : "";
    record(
      "presentation_challenge gives a fresh nonce for this site and purpose, signed by the dedicated challenge key",
      !chFault,
      chFault || `purpose=${chRes.purpose} ttl=${chClaims.exp - chClaims.iat}s`
    );

    const { json: inv } = await fetchJson(`${origin}/cryptography.json`, {}, fetchImpl);
    wellFormed("/cryptography.json", inv, { inventory: isCount, algorithms: listOf(isObject) });
    const inUse = new Set((inv.algorithms || []).filter((a) => a.status === "in_use").map((a) => a.id));
    const retired = new Set((inv.algorithms || []).filter((a) => a.status === "retired").map((a) => a.id));
    record(
      `Cryptographic inventory (#${hasSlh ? 10 : 3} or later: independent ml-dsa-65@2, wesolowski-vdf-rsa2048@1, argon2id@1, hmac-sha-256@1${hasSlh ? ", slh-dsa-sha2-128s@1" : ""})`,
      Number.isInteger(inv.inventory) &&
        inv.inventory >= (hasSlh ? 10 : 3) &&
        checkSlhMetadata(jwks, { inventory: inv }).inventoryOk &&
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
  const isHex = (v) => typeof v === "string" && v.length < 100_000 && /^(?:[0-9a-f]{2})+$/.test(v);
  const vec = await ask("sounding_test_vector", {}, {
    manifest_root: isDigest,
    manifest_size: (v) => v === manifest.size,
    difficulty: (v) => isCount(v) && v > 0,
    "beacon.keying_ms": listOf((v) => Number.isFinite(v) && v > 0),
    stream_hex: isHex,
    "submission.callsign": isText,
    "submission.life_hex": isHex,
    "submission.k_hex": isHex,
    "submission.pk_hex": isHex,
    "submission.ctr_hex": isHex,
    "submission.sig_hex": isHex,
    "submission.audit_path": listOf(isDigest),
  });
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

  return { ok: checks.every((c) => c.ok), origin, checks, notes };
}
