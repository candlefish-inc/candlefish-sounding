import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, sign, verify as nodeVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  SLH_ALG, b64urlEncode, canonicalJson, makeProtectedHeaderB64u,
  slhJwkThumbprintFromRaw, slhPublicBytesFromJwk, verifyManifestSlh, sha256,
  verifySlh128s, verifySlhCompactJws,
} from '../lib/crypto.mjs';
import { parseDnsPins } from '../lib/verify.mjs';

const bytes = (s) => Buffer.from(s);
const keys = generateKeyPairSync('slh-dsa-sha2-128s');
const pub = Buffer.from(keys.publicKey.export({ format: 'jwk' }).pub, 'base64url');
const kid = slhJwkThumbprintFromRaw(pub);
const jwk = { alg: SLH_ALG, kty: 'AKP', pub: b64urlEncode(pub), kid };
const jwks = { slh_keys: [jwk] };
const header = makeProtectedHeaderB64u('cf-sth+jwt', kid, SLH_ALG);
const baseClaims = { v: 1, iss: 'did:web:example.test', iat: 1, size: 0, root: '00'.repeat(32), history_sha256: b64urlEncode(sha256(bytes('[]'))) };
const payload = b64urlEncode(bytes(canonicalJson({ ...baseClaims, sig_slh: { alg: SLH_ALG, kid } })));
const classical = (p) => `${makeProtectedHeaderB64u('cf-sth+jwt', kid)}.${p}.${b64urlEncode(Buffer.alloc(64))}`;
const head = (p) => ({ v: 1, issuer: baseClaims.iss, iat: 1, size: 0, root: baseClaims.root, entries: [], history: [], sth: classical(p) });
const token = (h = header, p = payload, options = {}) => `${h}.${p}.${b64urlEncode(sign(null, bytes(`${h}.${p}`), { key: keys.privateKey, ...options }))}`;
const manifest = { ...head(payload), sth_slh: token() };
const clone = (x) => JSON.parse(JSON.stringify(x));
const badPad = (s) => {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const i = alphabet.indexOf(s.at(-1));
  return s.slice(0, -1) + alphabet[i | 1];
};

const nist = JSON.parse(readFileSync(new URL('./fixtures/nist-slh-dsa-sha2-128s.json', import.meta.url), 'utf8'));
const nistSigVer = nist.groups['sigVer-tg19'];
const nistSigGen = nist.groups['sigGen-tg19'];
const nistBytes = (value) => Buffer.from(value, nist.encoding);

test('NIST fixture retains the external pure-mode groups and all 14 sigVer outcomes', () => {
  assert.equal(nist.source.repository, 'https://github.com/usnistgov/ACVP-Server');
  assert.equal(nist.source.commit, '3adf0837732eab0f801b387692b2db2166687208');
  assert.equal(nist.source.files['gen-val/json-files/SLH-DSA-sigVer-FIPS205/prompt.json'],
    '42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad');
  assert.equal(nist.source.files['gen-val/json-files/SLH-DSA-sigVer-FIPS205/expectedResults.json'],
    'f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe');
  assert.equal(nist.parameterSet, SLH_ALG);
  assert.equal(nist.encoding, 'base64');
  assert.deepEqual(nist.byteFields, ['context', 'message', 'pk', 'signature']);
  for (const group of [nistSigVer, nistSigGen]) {
    assert.equal(group.parameterSet, SLH_ALG);
    assert.equal(group.signatureInterface, 'external');
    assert.equal(group.preHash, 'pure');
    assert.equal(group.testType, 'AFT');
    assert.equal(group.tgId, 19);
    for (const vector of group.tests) {
      for (const field of nist.byteFields) {
        assert.equal(nistBytes(vector[field]).toString('base64'), vector[field]);
      }
      assert.equal(nistBytes(vector.pk).length, 32);
    }
  }
  assert.deepEqual(nistSigVer.tests.map(({ tcId }) => tcId), Array.from({ length: 14 }, (_, i) => 253 + i));
  assert.ok(nistSigVer.tests.every(({ testPassed }) => typeof testPassed === 'boolean'));
  assert.deepEqual(nistSigVer.tests.filter(({ testPassed }) => testPassed).map(({ tcId }) => tcId), [258, 263]);
  assert.equal(nistSigGen.deterministic, true);
  assert.deepEqual(nistSigGen.tests.map(({ tcId }) => tcId), [159]);
});

test('native crypto agrees with all 14 NIST sigVer cases using their supplied contexts', (t) => {
  for (const vector of nistSigVer.tests) {
    const key = createPublicKey({
      key: { kty: 'AKP', alg: SLH_ALG, pub: nistBytes(vector.pk).toString('base64url') },
      format: 'jwk',
    });
    const context = nistBytes(vector.context);
    const actual = nodeVerify(null, nistBytes(vector.message), { key, context }, nistBytes(vector.signature));
    assert.equal(actual, vector.testPassed, `NIST sigVer tg19 tc${vector.tcId}, context=${context.length} bytes`);
    t.diagnostic(`tc${vector.tcId}: context=${context.length} bytes, expected=${vector.testPassed}, actual=${actual}`);
  }
});

test('Sounding agrees with NIST on compatible empty-context verification cases', () => {
  // Only tc266 in sigVer has an empty context, and it is a rejection.
  const emptyContext = nistSigVer.tests.filter(({ context }) => context === '');
  assert.deepEqual(emptyContext.map(({ tcId }) => tcId), [266]);
  for (const vector of emptyContext) {
    assert.equal(verifySlh128s(nistBytes(vector.pk), nistBytes(vector.message), nistBytes(vector.signature)),
      vector.testPassed, `NIST sigVer tg19 tc${vector.tcId}`);
  }
  // NIST's deterministic sigGen tc159 supplies a positive empty-context case.
  const vector = nistSigGen.tests[0];
  assert.equal(vector.context, '');
  assert.equal(verifySlh128s(nistBytes(vector.pk), nistBytes(vector.message), nistBytes(vector.signature)),
    true, 'NIST sigGen tg19 tc159');
});

test('Sounding keeps its empty-context profile for NIST signatures with nonempty contexts', () => {
  for (const vector of nistSigVer.tests.filter(({ testPassed }) => testPassed)) {
    assert.ok(nistBytes(vector.context).length > 0);
    // These signatures pass with NIST's contexts, but do not sign an empty-context message.
    assert.equal(verifySlh128s(nistBytes(vector.pk), nistBytes(vector.message), nistBytes(vector.signature)),
      false, `NIST sigVer tg19 tc${vector.tcId} is outside Sounding's empty-context profile`);
  }
});

test('native SLH-DSA pure mode binds message and empty context', () => {
  const message = bytes('functional conformance only');
  const signature = sign(null, message, keys.privateKey);
  assert.equal(signature.length, 7856);
  assert.equal(verifySlh128s(pub, message, signature), true);
  assert.equal(verifySlh128s(pub, bytes('different'), signature), false);
  assert.equal(verifySlh128s(pub, message, signature.subarray(1)), false);
  assert.equal(verifySlh128s(pub, message, Buffer.concat([signature, bytes('x')])), false);
  const withContext = sign(null, message, { key: keys.privateKey, context: bytes('context') });
  assert.equal(verifySlh128s(pub, message, withContext), false);
});

test('third signature requirement comes independently from signed payload and DNS', () => {
  assert.equal(verifyManifestSlh(manifest, jwks).ok, true);
  assert.equal(verifyManifestSlh(manifest, jwks, { dnsKid: kid }).verifiedMath, true);
  const missing = clone(manifest);
  delete missing.sth_slh;
  assert.equal(verifyManifestSlh(missing, jwks).error, 'third_signature_required');
  const old = head(b64urlEncode(bytes(canonicalJson(baseClaims))));
  assert.equal(verifyManifestSlh(old, {}).ok, true);
  assert.equal(verifyManifestSlh(old, jwks).ok, false);
  assert.equal(verifyManifestSlh(old, {}, { dnsKid: kid }).error, 'third_signature_required');
  assert.equal(verifyManifestSlh(manifest, jwks, { dnsKid: 'other' }).ok, false);
});

test('SLH JWS requires canonical alg, kid and typ, shared payload and exact signature size', () => {
  for (const h of [
    makeProtectedHeaderB64u('wrong+jwt', kid, SLH_ALG),
    makeProtectedHeaderB64u('cf-sth+jwt', kid, 'SLH-DSA-SHA2-192s'),
    b64urlEncode(bytes(JSON.stringify({ typ: 'cf-sth+jwt', kid, alg: SLH_ALG }))),
    b64urlEncode(bytes(canonicalJson({ alg: SLH_ALG, kid, typ: 'cf-sth+jwt', extra: true }))),
  ]) assert.equal(verifySlhCompactJws(pub, h, payload, token(h)).ok, false);
  assert.equal(verifySlhCompactJws(pub, header, payload, token(header, b64urlEncode(bytes('{}')))).ok, false);
  for (const size of [7855, 7857]) {
    assert.equal(verifySlhCompactJws(pub, header, payload, `${header}.${payload}.${b64urlEncode(Buffer.alloc(size))}`).ok, false);
  }
  const parts = manifest.sth_slh.split('.');
  parts[2] = badPad(parts[2]);
  assert.equal(verifySlhCompactJws(pub, header, payload, parts.join('.')).ok, false);
});

test('SLH keys and signed declaration reject wrong shape, wrong fingerprints and unused bits', () => {
  for (const key of [
    { ...jwk, pub: badPad(jwk.pub) }, { ...jwk, kid: 'other' },
    { ...jwk, pub: b64urlEncode(Buffer.alloc(31)) }, { ...jwk, pub: b64urlEncode(Buffer.alloc(33)) },
    { ...jwk, priv: 'secret' }, { ...jwk, key_ops: ['sign'] },
    { ...jwk, alg: 'SLH-DSA-SHA2-192s' },
  ]) assert.equal(slhPublicBytesFromJwk(key), null);
  for (const claim of [null, [], {}, { alg: SLH_ALG, kid, extra: true }, { alg: 'wrong', kid }]) {
    const p = b64urlEncode(bytes(canonicalJson({ ...baseClaims, sig_slh: claim })));
    assert.equal(verifyManifestSlh({ ...head(p), sth_slh: token(header, p) }, jwks).ok, false);
  }
  assert.equal(verifyManifestSlh(manifest, { slh_keys: [jwk, jwk] }).ok, false);
  assert.equal(verifyManifestSlh(manifest, { slh_keys: [] }).ok, false);
  assert.equal(verifyManifestSlh(manifest, { slh_keys: null }).ok, false);
  assert.equal(parseDnsPins([`v=cf3-slh; manifest_slh=${badPad(kid)}`]).cf3Slh, null);
});

test('SLH current-head payload must be canonical even with a valid signature', () => {
  const p = b64urlEncode(bytes(' ' + canonicalJson({ ...baseClaims, sig_slh: { alg: SLH_ALG, kid } })));
  const signed = token(header, p);
  assert.equal(verifySlhCompactJws(pub, header, p, signed).ok, true);
  assert.equal(verifyManifestSlh({ ...head(p), sth_slh: signed }, jwks).error, 'noncanonical_sth_payload');
});

test('SLH JWK permits only the optional manifest role and known members', () => {
  assert.equal(verifyManifestSlh(manifest, { slh_keys: [{ ...jwk, role: 'manifest' }] }).ok, true);
  assert.equal(verifyManifestSlh(manifest, jwks).ok, true);
  for (const extra of [{ role: 'online' }, { role: null }, { extra: true }]) {
    assert.equal(verifyManifestSlh(manifest, { slh_keys: [{ ...jwk, ...extra }] }).ok, false);
  }
});

test('standalone head validation rejects empty DNS kids, malformed parts and oversized tokens', () => {
  const old = head(b64urlEncode(bytes(canonicalJson(baseClaims))));
  for (const m of [manifest, old]) assert.equal(verifyManifestSlh(m, m === old ? {} : jwks, { dnsKid: '' }).ok, false);
  const parts = manifest.sth.split('.');
  for (const value of [null, 123, parts.slice(0, 2).join('.'), manifest.sth + '.extra', ['!', parts[1], parts[2]].join('.'), [parts[0], parts[1], '!'].join('.'), [parts[0] + '=', parts[1], parts[2]].join('.'), [parts[0], parts[1] + '=', parts[2]].join('.'), 'a'.repeat(32769)]) {
    assert.equal(verifyManifestSlh({ ...manifest, sth: value }, jwks).ok, false);
  }
  assert.equal(verifyManifestSlh({ ...manifest, sth_slh: 'a'.repeat(32769) }, jwks).ok, false);
  for (const k of [null, [], 'jwks']) assert.equal(verifyManifestSlh(old, k).ok, false);
  for (const m of [null, [], 'manifest', { ...manifest, extra: true }, { ...manifest, entries: [null] }, { ...manifest, history: [null] }]) assert.equal(verifyManifestSlh(m, jwks).ok, false);
  assert.equal(verifyManifestSlh(manifest, jwks, null).ok, false);
});

test('every head payload must be canonical JSON with its exact schema, even before SLH', () => {
  for (const text of [' ' + canonicalJson(baseClaims), canonicalJson({ ...baseClaims, extra: true }), canonicalJson({ ...baseClaims, iss: '\ud800' }), '{"v":1,"v":1}', '[]', 'null']) {
    const p = b64urlEncode(bytes(text));
    assert.equal(verifyManifestSlh(head(p), {}).ok, false, text);
  }
  const old = head(b64urlEncode(bytes(canonicalJson(baseClaims))));
  assert.equal(verifyManifestSlh(old, {}).ok, true);
  for (const field of ['v', 'iss', 'iat', 'size', 'root']) {
    const bad = { ...baseClaims }; delete bad[field];
    assert.equal(verifyManifestSlh(head(b64urlEncode(bytes(canonicalJson(bad)))), {}).ok, false, field);
  }
  const p = b64urlEncode(bytes(canonicalJson({ ...baseClaims, sig: { policy: 'cf-sig-v3', kids: [kid, kid] } })));
  const h = head(p);
  const pq = (data) => `${makeProtectedHeaderB64u('cf-sth+jwt', kid, 'ML-DSA-65')}.${data}.${b64urlEncode(Buffer.alloc(3309))}`;
  assert.equal(verifyManifestSlh({ ...h, sth_pq: pq(p) }, {}).ok, true);
  assert.equal(verifyManifestSlh({ ...h, sth_pq: pq(b64urlEncode(bytes(canonicalJson(baseClaims)))) }, {}).ok, false);
  assert.equal(verifyManifestSlh({ ...h, sth_pq: pq(p) + '.extra' }, {}).ok, false);
  assert.equal(verifyManifestSlh(h, {}).ok, false);
});
