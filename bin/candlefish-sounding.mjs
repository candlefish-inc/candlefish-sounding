#!/usr/bin/env node
/**
 * candlefish-sounding — Zero-dependency verifier and solver CLI for candlefish.ai.
 */

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  b64urlDecode,
  bytesToHex,
  canonicalJson,
  ed25519JwkThumbprintFromRaw,
  hexToBytes,
  importEd25519PublicJwk,
  isCompactJwsShape,
  makeProtectedHeaderB64u,
  merkleAuditPath,
  merkleLeafHash,
  ML_DSA_65_UNAVAILABLE_REASON,
  sha256Hex,
  SIG_POLICY_V3,
  utf8Bytes,
  verifyCompactJws,
  verifyHybridJws,
  verifyMerkleInclusion,
} from "../lib/crypto.mjs";
import { signPresentation, solveChallenge, soundingIntroduceNonce } from "../lib/sounding.mjs";
import {
  callMcp,
  checkPinnedSiteKeysAt,
  fetchBytes,
  fetchJson,
  resolveSiteKeyset,
  THIRD_SIGNATURE_UNCHECKED_NOTE,
  verifySite,
} from "../lib/verify.mjs";

const PKG = JSON.parse(readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "..", "package.json"), "utf8"));
const DEFAULT_ORIGIN = "https://candlefish.ai";

function usage() {
  console.log(`candlefish-sounding v${PKG.version}

Usage:
  candlefish-sounding verify [origin] [--json] [--skip-dns] [--skip-rekor] [--full-assets]
  candlefish-sounding solve [origin] [--introduce --name <n> --contact <c> --message <m>] [--json]
  candlefish-sounding check-cert <cert-jwt> [--pq <cert-pq-jwt>] [origin]
  candlefish-sounding --help | --version
`);
}

function argValue(args, flag) {
  const i = args.indexOf(flag);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : "";
}

function parseOriginArg(args, { valueFlags = [] } = {}) {
  const positionals = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (valueFlags.includes(a)) {
      i++;
      continue;
    }
    if (a.startsWith("--")) continue;
    positionals.push(a);
  }
  if (positionals.length === 0) return DEFAULT_ORIGIN;
  if (positionals.length > 1) {
    console.error(`Unexpected extra positional argument: ${positionals[1]}`);
    process.exit(2);
  }
  const raw = positionals[0].replace(/\/+$/, "");
  let u;
  try {
    u = new URL(raw);
  } catch {
    console.error(`Invalid origin URL (must include https:// or local http://localhost): ${raw}`);
    process.exit(2);
  }
  const isLocalHttp = u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost");
  if ((u.protocol !== "https:" && !isLocalHttp) || u.pathname !== "/" || u.search || u.hash) {
    console.error(`Refusing unsupported origin URL: ${raw}`);
    process.exit(2);
  }
  return `${u.protocol}//${u.host}`;
}

async function cmdVerify(args) {
  const origin = parseOriginArg(args);
  const asJson = args.includes("--json");
  const skipDns = args.includes("--skip-dns");
  const skipRekor = args.includes("--skip-rekor");
  const fullAssets = args.includes("--full-assets");

  const result = await verifySite(origin, { skipDns, skipRekor, fullAssets });
  if (asJson) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    for (const c of result.checks) {
      console.log(`${c.ok ? "ok  " : "FAIL"} ${c.name}${c.detail ? `: ${c.detail}` : ""}`);
    }
    for (const n of result.notes || []) {
      console.log(`note ${n}`);
    }
    const passed = result.checks.filter((c) => c.ok).length;
    console.log(`\n${passed}/${result.checks.length} checks passed for ${result.origin}.`);
  }
  process.exit(result.ok ? 0 : 1);
}

async function cmdCheckCert(args) {
  const cert = args[0] || "";
  const certPq = argValue(args, "--pq");
  const rest = args.slice(1);
  const origin = parseOriginArg(rest, { valueFlags: ["--pq"] });
  if (!cert || cert.split(".").length !== 3) {
    console.error("Provide a compact cf-sounding+jwt certificate.");
    process.exit(2);
  }
  const [{ json: jwks }, { json: facts }, manifest] = await Promise.all([
    fetchJson(`${origin}/.well-known/jwks.json`),
    fetchJson(`${origin}/facts.json`),
    // Only for a signed handover from a key that this version knows. Without it, the keys have to be the ones it knows.
    fetchJson(`${origin}/manifest.json`).then(({ json }) => json, () => null),
  ]);
  const { v3, edByRole, pqByRole } = resolveSiteKeyset(jwks, facts);
  const host = new URL(origin).hostname.toLowerCase().replace(/\.$/, "");
  const pinCheck = await checkPinnedSiteKeysAt(origin, { jwks, facts, manifest });
  if (pinCheck.known && !pinCheck.ok) {
    console.error(pinCheck.detail);
    process.exit(1);
  }
  const expectedDid = facts?.web?.did || `did:web:${host}`;
  const onlineJwk = edByRole.online;
  if (!onlineJwk) throw new Error("Online key not found or invalid in JWKS");
  const onlineKey = await importEd25519PublicJwk(onlineJwk);

  let claims = null;
  let pqVerifiedMath = false;
  if (v3) {
    const onlinePq = pqByRole.online;
    if (!onlinePq) throw new Error("Online ML-DSA-65 key not found or invalid in JWKS");
    const hyb = await verifyHybridJws({
      typ: "cf-sounding+jwt",
      classical: cert,
      pq: certPq,
      edKey: onlineKey,
      edKid: onlineJwk.kid,
      pqPubBytes: onlinePq.pub,
      pqKid: onlinePq.kid,
      requirePolicy: SIG_POLICY_V3,
    });
    if (!hyb.ok) {
      if (hyb.error === "ml_dsa_65_unavailable") {
        console.error(`Cannot verify cf-sig-v3 certificate: ${hyb.reason || ML_DSA_65_UNAVAILABLE_REASON}`);
      } else {
        console.error(
          `Invalid cf-sig-v3 certificate: ${hyb.error}${hyb.error === "second_signature_required" ? " (pass --pq <certificate_pq>)" : ""}`
        );
      }
      process.exit(1);
    }
    claims = hyb.claims;
    pqVerifiedMath = hyb.pqVerifiedMath;
  } else {
    claims = await verifyCompactJws(onlineKey, makeProtectedHeaderB64u("cf-sounding+jwt", onlineJwk.kid), cert);
  }
  const cnfX = claims?.cnf?.jwk?.x ? b64urlDecode(claims.cnf.jwk.x) : null;
  const cnfOk = Boolean(cnfX && cnfX.length === 32 && ed25519JwkThumbprintFromRaw(cnfX) === claims.cnf.jkt);
  if (!claims || claims.iss !== expectedDid || !Number.isInteger(claims.iat) || !Number.isInteger(claims.exp) || !cnfOk) {
    console.error("Invalid certificate signature, issuer, key binding, or claims.");
    process.exit(1);
  }
  const expired = claims.exp < Math.floor(Date.now() / 1000);
  console.log(JSON.stringify({ valid: !expired, expired, policy: v3 ? SIG_POLICY_V3 : "cf-sig-v1", pqVerifiedMath, claims }, null, 2));
  process.exit(expired ? 1 : 0);
}

async function cmdSolve(args) {
  const origin = parseOriginArg(args, { valueFlags: ["--name", "--contact", "--message"] });
  const asJson = args.includes("--json");
  const wantIntro = args.includes("--introduce");
  const agentName = argValue(args, "--name");
  const contact = argValue(args, "--contact");
  const message = argValue(args, "--message");
  if (wantIntro && (!agentName || !contact || !message)) {
    console.error("--introduce requires --name, --contact, and --message.");
    process.exit(2);
  }

  const [{ json: manifest }, { json: jwks }, { json: facts }] = await Promise.all([
    fetchJson(`${origin}/manifest.json`),
    fetchJson(`${origin}/.well-known/jwks.json`),
    fetchJson(`${origin}/facts.json`),
  ]);
  const { v3, edByRole, pqByRole } = resolveSiteKeyset(jwks, facts);
  const pinCheck = await checkPinnedSiteKeysAt(origin, { jwks, facts, manifest });
  if (pinCheck.known && !pinCheck.ok) {
    console.error(pinCheck.detail);
    process.exit(1);
  }
  if (!pinCheck.known && !asJson) {
    console.log(`note ${pinCheck.note}`);
  }
  const manifestJwk = edByRole.manifest;
  if (!manifestJwk) throw new Error("Manifest verification key missing or invalid in JWKS");
  const manifestKey = await importEd25519PublicJwk(manifestJwk);
  let sth = null;
  if (v3) {
    const manifestPq = pqByRole.manifest;
    if (!manifestPq) throw new Error("Manifest ML-DSA-65 key missing or invalid in JWKS");
    const hyb = await verifyHybridJws({
      typ: "cf-sth+jwt",
      classical: manifest.sth,
      pq: manifest.sth_pq,
      edKey: manifestKey,
      edKid: manifestJwk.kid,
      pqPubBytes: manifestPq.pub,
      pqKid: manifestPq.kid,
      requirePolicy: SIG_POLICY_V3,
    });
    if (!hyb.ok) {
      throw new Error(
        hyb.error === "ml_dsa_65_unavailable"
          ? `Cannot verify cf-sig-v3 manifest STH: ${hyb.reason || ML_DSA_65_UNAVAILABLE_REASON}`
          : `Manifest STH signature verification failed (${hyb.error})`
      );
    }
    sth = hyb.claims;
  } else {
    sth = await verifyCompactJws(manifestKey, makeProtectedHeaderB64u("cf-sth+jwt", manifestJwk.kid), manifest.sth);
  }
  const hasThirdSig = Object.hasOwn(manifest, "sth_slh") && manifest.sth_slh !== undefined;
  if (hasThirdSig && !isCompactJwsShape(manifest.sth_slh)) {
    throw new Error("Manifest carries a malformed sth_slh field");
  }
  if (!sth || sth.root !== manifest.root || sth.size !== manifest.size) {
    throw new Error("Manifest STH signature verification failed");
  }
  if (hasThirdSig && !asJson) {
    console.log(`note ${THIRD_SIGNATURE_UNCHECKED_NOTE}`);
  }

  const leafHashes = manifest.entries.map((e) => merkleLeafHash(utf8Bytes(canonicalJson(e))));
  const begin = (await callMcp(origin, "tools/call", { name: "sounding_begin", arguments: {} }))?.structuredContent;
  if (!begin?.ok) throw new Error(`sounding_begin failed: ${begin?.error}`);
  if (begin.manifest_root !== manifest.root || begin.manifest_size !== manifest.size) {
    throw new Error(`Manifest root mismatch between /manifest.json and sounding_begin (${begin.manifest_root})`);
  }

  const manifestRootBytes = hexToBytes(manifest.root);
  const solved = await solveChallenge(begin, async (leafIndex) => {
    const entry = manifest.entries[leafIndex];
    if (!entry) throw new Error(`Manifest missing leaf index ${leafIndex}`);
    const { bytes } = await fetchBytes(`${origin}${entry.path}`);
    if (bytes.length !== entry.len || sha256Hex(bytes) !== entry.sha256) {
      throw new Error(`Live document ${entry.path} does not match signed manifest entry`);
    }
    const pathBytes = merkleAuditPath(leafIndex, leafHashes);
    if (!verifyMerkleInclusion(leafHashes[leafIndex], leafIndex, leafHashes.length, pathBytes, manifestRootBytes)) {
      throw new Error(`Merkle inclusion proof failed for ${entry.path} (leaf ${leafIndex})`);
    }
    return { docBytes: bytes, auditPath: pathBytes.map(bytesToHex) };
  });

  const verified = (await callMcp(origin, "tools/call", { name: "sounding_verify", arguments: solved.args }))?.structuredContent;
  if (!verified?.ok) throw new Error(`sounding_verify failed: ${verified?.error}`);

  let introduction = null;
  if (wantIntro) {
    let challengeToken = null;
    let challengeNonce = null;
    if (v3) {
      const ch = (
        await callMcp(origin, "tools/call", {
          name: "presentation_challenge",
          arguments: { purpose: "sounding_introduce" },
        })
      )?.structuredContent;
      if (!ch?.ok) throw new Error(`presentation_challenge failed: ${ch?.error || "unknown_error"}`);
      challengeToken = ch.challenge_token;
      challengeNonce = ch.nonce;
    }
    const nonce = soundingIntroduceNonce({
      agent_name: agentName,
      contact,
      message,
      ...(challengeNonce ? { challenge_nonce: challengeNonce } : {}),
    });
    const introAud = `${(facts?.web?.origin || origin).replace(/\/+$/, "")}/mcp#sounding_introduce`;
    const presentation = await signPresentation(
      solved.keyPair.privateKey,
      verified.certificate,
      introAud,
      nonce
    );
    const introArgs = {
      certificate: verified.certificate,
      ...(v3 ? { certificate_pq: verified.certificate_pq, challenge_token: challengeToken } : {}),
      presentation,
      agent_name: agentName,
      contact,
      message,
    };
    introduction = (
      await callMcp(origin, "tools/call", {
        name: "sounding_introduce",
        arguments: introArgs,
      })
    )?.structuredContent;
    if (!introduction?.ok) {
      if (asJson) console.log(JSON.stringify({ solved: verified, introduction }, null, 2));
      console.error(`sounding_introduce failed: ${introduction?.error || "unknown_error"}`);
      process.exit(1);
    }
  }

  const out = { solved: verified, ...(introduction ? { introduction } : {}) };
  console.log(
    asJson
      ? JSON.stringify(out, null, 2)
      : `Solved Sounding: jti=${verified.claims.jti} logIndex=${verified.log?.index}` +
          (introduction ? ` introSeq=${introduction.seq}` : "")
  );
}

const argv = process.argv.slice(2);
const cmd = argv[0];
if (!cmd || cmd === "--help" || cmd === "-h") {
  usage();
  process.exit(0);
}
if (cmd === "--version" || cmd === "-v") {
  console.log(PKG.version);
  process.exit(0);
}

(async () => {
  if (cmd === "verify") return cmdVerify(argv.slice(1));
  if (cmd === "check-cert") return cmdCheckCert(argv.slice(1));
  if (cmd === "solve") return cmdSolve(argv.slice(1));
  console.error(`Unknown command: ${cmd}`);
  usage();
  process.exit(2);
})().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
