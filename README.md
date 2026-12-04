# candlefish-sounding

<p>
  <a href="https://candlefish.ai"><img src="https://img.shields.io/badge/site-candlefish.ai-0B0B0C?style=flat-square&labelColor=16181D&color=8FB0F5" alt="candlefish.ai" /></a>
  <a href="https://mcptry.com/servers/ai.candlefish/public"><img src="https://mcptry.com/badge/ai.candlefish/public" alt="mcptry" /></a>
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers/ai.candlefish%2Fpublic/versions/latest"><img src="https://img.shields.io/badge/MCP_Registry-ai.candlefish%2Fpublic-0B0B0C?style=flat-square&labelColor=16181D&color=8FB0F5" alt="Official MCP Registry" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D22-0B0B0C?style=flat-square&labelColor=16181D&color=EC754A" alt="Node 22+" />
  <img src="https://img.shields.io/badge/dependencies-0-0B0B0C?style=flat-square&labelColor=16181D&color=A4A4AC" alt="Zero runtime dependencies" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-0B0B0C?style=flat-square&labelColor=16181D&color=A4A4AC" alt="MIT License" /></a>
</p>

Zero-dependency Node.js CLI for independently verifying [`candlefish.ai`](https://candlefish.ai) from primary cryptographic proofs — DNS key pins, offline RFC 6962 Merkle manifests, online browser-asset digests, Sigstore Rekor transparency anchors, the append-only Sounding log, and Sounding v2 challenges.

## Quick start

Requires Node.js 22 or newer (built-in WebCrypto, `node:crypto`, `node:dns/promises`, and `fetch`; zero third-party runtime dependencies).

```bash
git clone https://github.com/candlefish-inc/candlefish-sounding.git
cd candlefish-sounding

# Run all 13 live cryptographic checks against candlefish.ai
node bin/candlefish-sounding.mjs verify https://candlefish.ai
```

## Verification chain

`candlefish-sounding verify https://candlefish.ai` independently checks six layers without trusting the origin alone:

| Layer | Primary source | What is verified |
|---|---|---|
| **1. DNS & key identity** | `TXT _candlefish-keys.candlefish.ai` · `/.well-known/jwks.json` · `/.well-known/did.json` · `/facts.json` | Recomputes RFC 7638 SHA-256 thumbprints, verifies DID `kid` and Ed25519 `x` parity, confirms key-role separation, and matches DNS pins |
| **2. Offline Merkle manifest** | `/manifest.json` · all 14 listed leaves · MCP `manifest_proof` | Verifies `cf-sth+jwt` under the offline manifest key only, checks monotonic STH `history`, strict UTF-8 entry order, live byte length, SHA-256, `ETag`, `Repr-Digest`, `Content-Type`, rebuilt RFC 6962 root, and RFC 9162 inclusion proofs |
| **3. Human page assets** | `/assets.json` · all 10 static assets | Verifies `cf-assets+jwt` under the online Worker key and confirms every served page asset byte-for-byte |
| **4. Sigstore Rekor anchor** | `/anchor.json` · `rekor.sigstore.dev` | Verifies offline manifest DSSE and online Sounding log DSSE with strict key-role separation; verifies Rekor ECDSA P-256 SET, signed checkpoint note, DSSE verifier PEM, and RFC 9162 inclusion proof against Rekor's pinned v1 public key |
| **5. Public Sounding log** | `/soundings.json` · MCP `soundings_head`, `soundings_entries`, `soundings_proof` | Verifies `cf-log+jwt` under the online key, RFC 6962 inclusion proof, and non-trivial RFC 9162 prefix consistency proof (`floor(size / 2) -> size`) cross-checked against rebuilt prefix leaves |
| **6. Sounding v2 primitives** | MCP `sounding_test_vector` | Independently checks Morse decoding, Berlekamp-Massey GF(2) LFSR recovery, 32×32 toroidal Conway's Game of Life, HKDF-SHA256 binding, proof of work, and Ed25519 proof of possession |

## Commands

```bash
# Live verification (human-readable or JSON)
node bin/candlefish-sounding.mjs verify https://candlefish.ai
node bin/candlefish-sounding.mjs verify https://candlefish.ai --json

# Offline verification of a cf-sounding+jwt certificate
node bin/candlefish-sounding.mjs check-cert "<cf-sounding+jwt>" https://candlefish.ai

# Solve the voluntary Sounding v2 challenge (verifies leaf digest & Merkle proof locally before submitting; appends one public entry to /soundings.json)
node bin/candlefish-sounding.mjs solve https://candlefish.ai

# Solve and deliver one optional private signed introduction (never published)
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
