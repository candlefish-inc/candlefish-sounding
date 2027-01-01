# candlefish-sounding

<p>
  <a href="https://candlefish.ai"><img src="https://img.shields.io/badge/site-candlefish.ai-3468B2?style=flat-square&labelColor=0F151B&color=3468B2" alt="candlefish.ai" /></a>
  <a href="https://mcptry.com/servers/ai.candlefish/public"><img src="https://mcptry.com/badge/ai.candlefish/public" alt="mcptry" /></a>
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers/ai.candlefish%2Fpublic/versions/latest"><img src="https://img.shields.io/badge/MCP_Registry-ai.candlefish%2Fpublic-3468B2?style=flat-square&labelColor=0F151B&color=3468B2" alt="Official MCP Registry" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D24.22.1-3468B2?style=flat-square&labelColor=0F151B&color=3468B2" alt="Node 24.22.1+ (native ML-DSA-65 and SLH-DSA-SHA2-128s)" />
  <img src="https://img.shields.io/badge/dependencies-0-3468B2?style=flat-square&labelColor=0F151B&color=566370" alt="Zero runtime dependencies" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-3468B2?style=flat-square&labelColor=0F151B&color=566370" alt="MIT License" /></a>
</p>

Zero-dependency Node.js CLI for independently verifying [`candlefish.ai`](https://candlefish.ai) from primary cryptographic proofs: built-in 10-key pins for `candlefish.ai` (five Ed25519, four independent FIPS-204 ML-DSA-65, and one offline FIPS-205 SLH-DSA-SHA2-128s manifest key), DNSSEC-validated key pins across four TXT records (`v=cf1`, `v=cf2-pq`, `v=cf2-roles`, `v=cf3-slh`) via two independent DoH resolvers, five-role Ed25519 + independent FIPS-204 ML-DSA-65 signatures (`cf-sig-v3`, zero grace window), triple-signed offline RFC 6962 Merkle manifests (Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128s), offline `/release.json` binding for dedicated `assets`-signed page asset digests, Sigstore Rekor transparency anchors with companion ML-DSA-65 PAE signatures, the dedicated `log`-signed Sounding/Descent log, stateless `presentation_challenge` nonces, the published cryptography inventory (currently revision 11), and Sounding v2 challenges.

## Quick start

Requires Node.js 24.22.1 or newer with native ML-DSA-65 and SLH-DSA-SHA2-128s support, including AKP JWK import (zero third-party runtime dependencies). The minimum tested build uses OpenSSL 3.5.9. The `verify` command checks FIPS-204 ML-DSA-65 and FIPS-205 SLH-DSA-SHA2-128s signatures through native `node:crypto`; it does not bundle a pure-JavaScript SLH implementation. No answer is read past a limit, and a document that is not JSON or lacks a field fails with its name and the field. A build missing a required algorithm fails closed and states why rather than passing on structure alone.

This tool carries all ten signing key IDs of `candlefish.ai` (five Ed25519, four ML-DSA-65, and the offline SLH-DSA-SHA2-128s manifest key) inside its own source. If the live keys on `candlefish.ai` differ, or if the SLH-DSA manifest key is missing, verification fails so changing both the site and its DNS inside one account is caught. For any other host, the tool notes that it knows no keys for that host and checks against the site's keys and DNS.

When `/manifest.json` lists `/release.json`, its `files.digest` and `files.count` must match `/assets.json`, binding the served page files to the offline manifest keys. `candlefish.ai` has signed it since December 23, 2026, so there a list without it fails: otherwise somebody could put an older signed list back, and nothing would tell. Any other site without it passes with a plain note.

The `candlefish.ai` manifest carries a third signature (`sth_slh`) alongside its live `v=cf3-slh` DNSSEC pin. This version verifies `sth_slh` with native Node crypto in pure mode and an empty context. The signed `sig_slh` claim, published `slh_keys`, and the `v=cf3-slh` DNS record each require it independently, and built-in pins require the `candlefish.ai` SLH-DSA manifest key. Missing or invalid signatures fail. The native path requires Node 24.22.1 or newer (minimum tested with OpenSSL 3.5.9); a build without SLH-DSA support fails closed when it is required.

Publishing `slh_keys` also requires the third signature and cryptography inventory revision 10 or later (live `candlefish.ai` is at revision 11), including `slh-dsa-sha2-128s@1`. Manifests with a third signature or requirement must bind their history with `history_sha256`, use the defined member lists and match the outer `iat` to the signed head. These additional rules do not apply to a two-signature manifest with no third-signature declaration, key, signature or DNS requirement. DNS key fields use their defined names and values, accept ASCII spaces around separators, and may appear in any order after the version field; Unicode whitespace is rejected.

Optional signed key handover (`manifest.handover`, `standby_keys`, `retired_keys`, `v=cf3-standby`, and `v=cf3-next`) lets `manifest_pq` rotate or recover without a verification gap across DNS propagation. A planned `rotate` handover is co-signed by the retired `manifest_pq` key, the new `manifest_pq` key, the active Ed25519 manifest key, and the active SLH-DSA manifest key when published; an emergency `recover` handover replaces the old key's vote with a recovery-only standby key that must match DNS `v=cf3-standby` (and, for built-in pinned hosts, an embedded `ml_dsa_65_standby` pin). Each handover statement binds `last_sth_sha256` to `manifest.history[manifest.history.length - 1]`, so a statement covers one release transition; subsequent releases either drop `handover` once DNS pins match or carry a newly signed handover anchored to their immediate predecessor.

A handover has a window of seven days at most. Until it ends, DNS and the keys built into this tool may still name the old `manifest_pq` key. After it, both have to name the new one: `verify` then fails for whichever still names the old key and says on which day the window ended. `check-cert` and `solve` ask no resolver. They follow the same handover from the built-in keys, and for a `recover` handover they need the embedded standby pin.

```bash
git clone https://github.com/candlefish-inc/candlefish-sounding.git
cd candlefish-sounding

# Run all live cryptographic checks against candlefish.ai
node bin/candlefish-sounding.mjs verify https://candlefish.ai
```

## Verification chain

`candlefish-sounding verify https://candlefish.ai` independently checks seven layers without trusting the origin alone:

| Layer | Primary source | What is verified |
|---|---|---|
| **1. Built-in pins, DNSSEC & 10-key identity** | Built-in `candlefish.ai` 10-key pins · `TXT _candlefish-keys.candlefish.ai` via Cloudflare and Google DoH (`AD=true`, `v=cf1`, `v=cf2-pq`, `v=cf2-roles`, `v=cf3-slh`) · `/.well-known/jwks.json` · `/.well-known/did.json` · `/facts.json` | Recomputes RFC 7638 (5 Ed25519 roles) and RFC 9964 / AKP (4 independent ML-DSA-65 roles and 1 SLH-DSA-SHA2-128s manifest key) thumbprints, compares `candlefish.ai` live keys against the 10 key IDs carried in this tool (noting unknown keys for other hosts), verifies DID parity and `facts.json` `third_keys` binding, confirms zero-grace `cf-sig-v3`, requires DNSSEC `AD=true` and matching answers from both resolvers, and matches all DNSSEC TXT pin records |
| **2. Offline Merkle manifest** | `/manifest.json` · all listed leaves · MCP `manifest_proof` | Verifies triple-signed `cf-sth+jwt` (`sth` + `sth_pq` + `sth_slh`) under the offline `manifest` Ed25519, ML-DSA-65, and SLH-DSA-SHA2-128s keys only (or dual-signed on two-signature hosts), monotonic STH `history`, strict UTF-8 entry order, live byte length, SHA-256, `ETag`, the SHA-256 in the digest fields (`Unencoded-Digest`, and `Repr-Digest` where the answer has no content coding: one of them has to be there, and each that is has to be right), `Content-Type`, rebuilt RFC 6962 root, and RFC 9162 inclusion proofs |
| **3. Human page assets & offline release** | `/assets.json` · `/release.json` · served static assets | Verifies dual-signed `cf-assets+jwt` (`statement` + `statement_pq`) under the dedicated `assets` Ed25519 + ML-DSA-65 keys (confirming cross-role rejection under `online`), verifies that offline-signed `/release.json` `files.digest` and `files.count` match `/assets.json` when listed in `/manifest.json` (its absence fails for `candlefish.ai` and is noted for any other site), and verifies served page assets (`--full-assets` hashes every `.m4s` film segment byte-for-byte) |
| **4. Sigstore Rekor anchors** | `/anchor.json` · `rekor.sigstore.dev` | Verifies offline `manifest_anchor` (`manifest` + `manifest_pq`) and live `sounding_log_anchor` (`log` + `log_pq`) DSSE v1 envelopes and companion ML-DSA-65 PAE signatures with strict role separation. For the manifest anchor, and for the log anchor once a release has sent its head there, also Rekor's ECDSA P-256 SET, signed checkpoint note, verifier PEM, and RFC 9162 inclusion proof (a log head that has no entry there is noted as not checked) |
| **5. Public Sounding & Descent log** | `/soundings.json` · MCP `soundings_head`, `soundings_entries`, `soundings_proof` | Verifies dual-signed `cf-log+jwt` (`checkpoint` + `checkpoint_pq`) under dedicated `log` keys, RFC 6962 inclusion proof, and non-trivial RFC 9162 prefix consistency proof that ends at the head that is signed |
| **6. Fresh nonces & cryptography inventory** | MCP `presentation_challenge` · `/cryptography.json` | Verifies that a fresh 16-byte nonce is signed by the dedicated `challenge` key, for this site and purpose, and lives no longer than ten minutes. This machine's clock may be five minutes off. Its HMAC-SHA-256 tag is for the server: only the server has that key, so the tool checks the length and no more. Also checks that the published cryptography inventory is revision 10 or later when SLH-DSA is published (live `candlefish.ai` is at revision 11, including `slh-dsa-sha2-128s@1`; revision 3 or later on two-signature hosts) with `ml-dsa-65@2`, `wesolowski-vdf-rsa2048@1`, `argon2id@1`, `hmac-sha-256@1`, and retired `ml-dsa-65@1` and `scrypt@1` |
| **7. Sounding v2 primitives** | MCP `sounding_test_vector` | Independently checks Morse decoding, Berlekamp-Massey GF(2) LFSR recovery, 32×32 toroidal Conway's Game of Life, HKDF-SHA256 binding, proof of work, and Ed25519 proof of possession |

## Commands

```bash
# Live verification (human-readable, JSON, or full media hashing)
node bin/candlefish-sounding.mjs verify https://candlefish.ai
node bin/candlefish-sounding.mjs verify https://candlefish.ai --json
node bin/candlefish-sounding.mjs verify https://candlefish.ai --full-assets

# Offline verification of a cf-sig-v3 certificate pair (Ed25519 + ML-DSA-65)
node bin/candlefish-sounding.mjs check-cert "<cf-sounding+jwt>" --pq "<certificate_pq>" https://candlefish.ai

# Solve the voluntary Sounding v2 challenge (verifies leaf digest & Merkle proof locally before submitting; appends one public entry to /soundings.json)
node bin/candlefish-sounding.mjs solve https://candlefish.ai

# Solve and deliver one optional private signed introduction (automatically requests a fresh presentation_challenge nonce under cf-sig-v3)
node bin/candlefish-sounding.mjs solve https://candlefish.ai \
  --introduce --name "My Agent" --contact "ops@example.com" --message "Verified and solved."
```

## Testing

```bash
npm test
npm run verify:live
```

## License

MIT
