# candlefish-sounding

<p>
  <a href="https://candlefish.ai"><img src="https://img.shields.io/badge/site-candlefish.ai-0B0B0C?style=flat-square&labelColor=16181D&color=8FB0F5" alt="candlefish.ai" /></a>
  <a href="https://mcptry.com/servers/ai.candlefish/public"><img src="https://mcptry.com/badge/ai.candlefish/public" alt="mcptry" /></a>
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers/ai.candlefish%2Fpublic/versions/latest"><img src="https://img.shields.io/badge/MCP_Registry-ai.candlefish%2Fpublic-0B0B0C?style=flat-square&labelColor=16181D&color=8FB0F5" alt="Official MCP Registry" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D22-0B0B0C?style=flat-square&labelColor=16181D&color=EC754A" alt="Node 22+ (native ML-DSA-65 on Node 24.7+)" />
  <img src="https://img.shields.io/badge/dependencies-0-0B0B0C?style=flat-square&labelColor=16181D&color=A4A4AC" alt="Zero runtime dependencies" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-0B0B0C?style=flat-square&labelColor=16181D&color=A4A4AC" alt="MIT License" /></a>
</p>

Zero-dependency Node.js CLI for independently verifying [`candlefish.ai`](https://candlefish.ai) from primary cryptographic proofs — DNSSEC key pins (`v=cf1`, `v=cf2-pq`, `v=cf2-roles`), five-role Ed25519 + independent FIPS-204 ML-DSA-65 signatures (`cf-sig-v3`, zero grace window), offline RFC 6962 Merkle manifests, dedicated `assets`-signed page asset digests, Sigstore Rekor transparency anchors with companion ML-DSA-65 PAE signatures, the dedicated `log`-signed Sounding/Descent log, stateless `presentation_challenge` nonces, Cryptographic Inventory #3, and Sounding v2 challenges.

## Quick start

Requires Node.js 22 or newer (zero third-party runtime dependencies). On Node.js 24.7+ (OpenSSL 3.5+), every FIPS-204 ML-DSA-65 post-quantum lattice signature is verified mathematically via native `node:crypto`.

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
| **1. DNSSEC & 9-key identity** | `TXT _candlefish-keys.candlefish.ai` (`v=cf1`, `v=cf2-pq`, `v=cf2-roles`) · `/.well-known/jwks.json` · `/.well-known/did.json` · `/facts.json` | Recomputes RFC 7638 (5 Ed25519 roles) and RFC 9964 (4 independent ML-DSA-65 roles) thumbprints, verifies DID parity, confirms zero-grace `cf-sig-v3`, and matches all three DNSSEC TXT pin records |
| **2. Offline Merkle manifest** | `/manifest.json` · all 21 listed leaves · MCP `manifest_proof` | Verifies dual-signed `cf-sth+jwt` (`sth` + `sth_pq`) under the offline `manifest` Ed25519 + ML-DSA-65 keys only, monotonic STH `history`, strict UTF-8 entry order, live byte length, SHA-256, `ETag`, `Repr-Digest`, `Content-Type`, rebuilt RFC 6962 root, and RFC 9162 inclusion proofs |
| **3. Human page assets** | `/assets.json` · served static assets | Verifies dual-signed `cf-assets+jwt` (`statement` + `statement_pq`) under the dedicated `assets` Ed25519 + ML-DSA-65 keys (confirming cross-role rejection under `online`) and verifies served page assets (`--full-assets` hashes every `.m4s` film segment byte-for-byte) |
| **4. Sigstore Rekor anchors** | `/anchor.json` · `rekor.sigstore.dev` | Verifies offline `manifest_anchor` (`manifest` + `manifest_pq`) and live `sounding_log_anchor` (`log` + `log_pq`) DSSE v1 envelopes and companion ML-DSA-65 PAE signatures with strict role separation, plus Rekor ECDSA P-256 SET, signed checkpoint note, verifier PEM, and RFC 9162 inclusion proof |
| **5. Public Sounding & Descent log** | `/soundings.json` · MCP `soundings_head`, `soundings_entries`, `soundings_proof` | Verifies dual-signed `cf-log+jwt` (`checkpoint` + `checkpoint_pq`) under dedicated `log` keys, RFC 6962 inclusion proof, and non-trivial RFC 9162 prefix consistency proof |
| **6. Fresh nonces & Inventory #3** | MCP `presentation_challenge` · `/cryptography.json` | Verifies fresh 16-byte server nonces signed by the dedicated `challenge` key with 256-bit HMAC-SHA-256 MAC and checks Cryptographic Inventory #3 (`ml-dsa-65@2`, `wesolowski-vdf-rsa2048@1`, `argon2id@1`, `hmac-sha-256@1`; retired `ml-dsa-65@1` and `scrypt@1`) |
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
