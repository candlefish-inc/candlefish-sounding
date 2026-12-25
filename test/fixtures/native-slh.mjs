import { createPublicKey, generateKeyPairSync } from 'node:crypto';

let cached;

/** Ephemeral test keys, created only when a test needs a real SLH signature. */
export function nativeSlhTestKeys() {
  if (cached !== undefined) return cached;
  try {
    const keys = generateKeyPairSync('slh-dsa-sha2-128s');
    const jwk = keys.publicKey.export({ format: 'jwk' });
    // Some runtimes can generate the key but cannot use the JWK interface.
    createPublicKey({ key: jwk, format: 'jwk' });
    cached = { ...keys, raw: Buffer.from(jwk.pub, 'base64url') };
  } catch {
    cached = null;
  }
  return cached;
}
