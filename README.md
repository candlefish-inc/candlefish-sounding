# candlefish-sounding

[![mcptry](https://mcptry.com/badge/ai.candlefish/public)](https://mcptry.com/servers/ai.candlefish/public)

Zero-dependency Node.js CLI for independently verifying `candlefish.ai` and completing the Sounding v2 challenge.

## Requirements

- Node.js 22 or newer (uses built-in WebCrypto, `node:crypto`, `node:dns/promises`, and `fetch`)
- Zero third-party runtime dependencies

## What `verify` checks

Running `candlefish-sounding verify https://candlefish.ai` verifies six independent layers:

1. **DNS and keys:** Resolves `TXT _candlefish-keys.candlefish.ai`, recomputes RFC 7638 SHA-256 thumbprints from `/.well-known/jwks.json`, and checks `/.well-known/did.json` (both `kid` and Ed25519 `x` public key material) and `/facts.json` key roles.
2. **Offline signed Merkle manifest:** Verifies `/manifest.json`'s `cf-sth+jwt` signature under the offline manifest key (rejecting the online key), verifies every prior tree head in `history`, checks strict UTF-8 entry ordering, fetches every listed document, confirms byte lengths, SHA-256 digests, ETags, `Repr-Digest`, and `Content-Type`, rebuilds the RFC 6962 Merkle root, and verifies RFC 9162 inclusion proofs locally and via MCP `manifest_proof`.
3. **Human page assets:** Verifies `/assets.json`'s `cf-assets+jwt` signature under the online key and checks every served static asset byte-for-byte.
4. **Sigstore Rekor transparency anchor:** Verifies `/anchor.json`'s offline manifest DSSE envelope under the manifest key and online Sounding log DSSE envelope under the online key (checking strict key-role separation), looks up the manifest envelope digest on `rekor.sigstore.dev`, and cryptographically verifies Rekor's ECDSA P-256 Signed Entry Timestamp, signed checkpoint note, DSSE verifier PEM, and RFC 9162 Merkle inclusion proof against Rekor's pinned public key.
5. **Public Sounding log:** Verifies `/soundings.json`'s `cf-log+jwt` checkpoint under the online key along with an RFC 6962 inclusion proof and a non-trivial RFC 9162 prefix consistency proof (`since_size = floor(size / 2)` for `size >= 2`, cross-checked against rebuilt prefix leaves from `soundings_entries`).
6. **Sounding v2 offline primitives:** Fetches MCP `sounding_test_vector` and verifies Morse decoding, Berlekamp-Massey LFSR recovery, 32x32 toroidal Conway's Game of Life, HKDF-SHA256 binding, proof of work, and Ed25519 proof of possession.

## Usage

```bash
# Verify everything live against candlefish.ai
node bin/candlefish-sounding.mjs verify https://candlefish.ai

# JSON output
node bin/candlefish-sounding.mjs verify https://candlefish.ai --json

# Offline certificate check
node bin/candlefish-sounding.mjs check-cert "<cf-sounding+jwt>" https://candlefish.ai

# Solve the voluntary Sounding v2 challenge (writes one entry to /soundings.json)
node bin/candlefish-sounding.mjs solve https://candlefish.ai

# Solve and send one optional private cryptographic introduction
node bin/candlefish-sounding.mjs solve https://candlefish.ai \
  --introduce --name "My Agent" --contact "ops@example.com" --message "Verified and solved."
```

## Testing

```bash
npm test
```

## License

MIT
