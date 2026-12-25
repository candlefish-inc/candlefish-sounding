import assert from 'node:assert/strict';
import test from 'node:test';
import { b64urlEncode, SLH_ALG } from '../lib/crypto.mjs';
import { parseStrictJson } from '../lib/strict-json.mjs';
import { checkSlhMetadata, fetchJson, parseDnsPin, parseDnsPins, parseDohTxtData, queryDohTxt } from '../lib/verify.mjs';

const kid = b64urlEncode(Buffer.alloc(32, 7));
const pin = `v=cf3-slh; manifest_slh=${kid}`;
const resolver = { name: 'offline', url: 'https://resolver.test/?name={name}' };
const name = '_candlefish-keys.example.test';
const answer = { name: name.toUpperCase() + '.', type: 16, data: `"${pin}"` };
const query = (doc) => queryDohTxt(name, resolver, async () => Response.json(doc));

test('DNS presentation uses decimal escapes, split strings and bounded RFC 1035 segments', () => {
  for (const raw of [pin, ` \t${pin}\n`, `"${pin}"`, `"  ${pin}  "`, `"v=cf3-" "slh; manifest_slh=${kid}"`, `"v=cf3-slh ; manifest_slh=${kid}"`, `"\\118=cf3-slh; manifest_slh=${kid}"`]) {
    assert.equal(parseDnsPins([raw]).cf3Slh?.manifest_slh, kid, raw);
  }
  assert.equal(parseDohTxtData('"\\118"'), 'v');
  assert.equal(parseDohTxtData('"\\v"'), 'v');
  assert.equal(parseDohTxtData('"\\255"'), '\u00ff');
  assert.equal(parseDohTxtData('"' + 'a'.repeat(255) + '"'), 'a'.repeat(255));
  assert.equal(parseDohTxtData('"' + '😀'.repeat(63) + 'abc"'), '😀'.repeat(63) + 'abc');
  assert.equal(parseDohTxtData('"' + '\\255'.repeat(255) + '"'), '\u00ff'.repeat(255));
  for (const raw of ['"\\12"', '"\\9"', '"\\256"', '"\\000"', '"\\009"', '"\\127"', '"\\128"', '"\\159"', '"\u0085"', '\u0085' + pin, '"bad\ttext"', '"bad\ntext"', '"unterminated', '"ok"junk', '"a""b"', 'abc"def', 'abc\\', '"' + 'a'.repeat(256) + '"', 'a'.repeat(4097), 'a'.repeat(65537)]) {
    assert.equal(parseDohTxtData(raw), null, JSON.stringify(raw.slice(0, 100)));
  }
});

test('every unknown dedicated-label TXT string fails closed', () => {
  for (const raw of [null, {}, [], '', 'v=spf1 -all', 'v=cf4; manifest_slh=' + kid, 'V=cf3-slh; manifest_slh=' + kid, 'v=CF3-SLH; manifest_slh=' + kid, `manifest_slh=${kid}; v=cf3-slh`, `v = cf3-slh; manifest_slh=${kid}`, `v=cf3-slh manifest_slh=${kid}`, `v=cf3-slh; manifest_slh =${kid}`, `v=cf3-slh; manifest_slh=${kid};`, `v=cf3-slh; manifest_slh=${kid.slice(0, -1)}B`]) {
    const parsed = parseDnsPins([raw]);
    assert.ok(parsed.malformed.length, JSON.stringify(raw));
  }
  assert.ok(parseDnsPins(null).malformed.length);
  assert.equal(parseDnsPin([`v=cf1; manifest=${kid}; online=${kid}`, 'v=unknown']), null);
  assert.ok(parseDnsPins(Array(129).fill(pin)).malformed.length);
  const duplicate = parseDnsPins([pin, pin]);
  assert.deepEqual(duplicate.duplicates, ['v=cf3-slh']);
  assert.equal(duplicate.cf3Slh, null);
});

test('DoH envelope requires authenticated complete answers with every owner correct', async () => {
  const good = { Status: 0, AD: true, Answer: [answer] };
  assert.equal((await query(good)).ok, true);
  for (const doc of [null, [], { ...good, Status: 2 }, { ...good, Status: '0' }, { ...good, AD: false }, { ...good, TC: true }, { ...good, CD: true }, { ...good, Answer: null }, { ...good, Answer: {} }, { ...good, Answer: [answer, null] }, { ...good, Answer: [{ ...answer, name: 'evil.example.' }] }, { ...good, Answer: [answer, { type: 46, name: 'evil.example.', data: 'rrsig' }] }, { ...good, Answer: [answer, { ...answer, data: null }] }, { ...good, Answer: [answer, { ...answer, data: 'v=unknown' }] }]) {
    assert.equal((await query(doc)).ok, false, JSON.stringify(doc));
  }
});

test('strict raw JSON rejects duplicates, invalid Unicode, depth and size before verification', async () => {
  assert.deepEqual(parseStrictJson('{"a":[1,true,null,"ok"]}'), { a: [1, true, null, 'ok'] });
  for (const text of ['{"a":1,"a":2}', '{"a":1,"\\u0061":2}', '{"x":"\\ud800"}', '{"\\udfff":0}', '1e999', '[1,]', '['.repeat(66) + '0' + ']'.repeat(66)]) {
    assert.throws(() => parseStrictJson(text), undefined, text);
    await assert.rejects(fetchJson('https://example.test/manifest.json', {}, async () => new Response(text)));
  }
  for (const [path, max] of [['/manifest.json', 4 * 1024 * 1024], ['/.well-known/jwks.json', 256 * 1024]]) {
    await assert.rejects(fetchJson('https://example.test' + path, {}, async () => new Response(' '.repeat(max + 1))), /longer/);
  }
});

test('oversized DoH responses preserve the resolver URL and byte limit diagnostic', async () => {
  let pieces = 0;
  const google = { name: 'Google', url: 'https://dns.google/resolve?name={name}&type=TXT' };
  const result = await queryDohTxt(name, google, async () => new Response(new ReadableStream({
    pull(controller) { pieces++; controller.enqueue(new Uint8Array(1 << 20).fill(32)); },
  })));
  assert.equal(result.ok, false);
  assert.equal(result.reachable, false);
  assert.equal(result.error, `https://dns.google/resolve?name=${name}&type=TXT is longer than the 262144 bytes it may have`);
  assert.match(`${result.name}: ${result.error}`, /Google: https:\/\/dns\.google\/resolve\?\S+ is longer than the 262144 bytes it may have/);
  assert.ok(pieces < 4, `${pieces} pieces of a megabyte`);
});

test('SLH facts, inventory 10 and DID role exclusion are independent checks', () => {
  const jwks = { slh_keys: [{ kid }] };
  const docs = {
    facts: { verification: { third_keys: [{ role: 'manifest', alg: SLH_ALG, kid }] } },
    didDoc: { verificationMethod: [{ publicKeyJwk: { alg: 'Ed25519', kid: 'old' } }] },
    inventory: { inventory: 10, algorithms: [{ id: 'slh-dsa-sha2-128s@1', status: 'in_use' }], keys: { published: [{ role: 'manifest', algorithm: 'slh-dsa-sha2-128s@1', kid }] } },
  };
  assert.deepEqual(checkSlhMetadata(jwks, docs), { factsOk: true, didOk: true, inventoryOk: true });
  const clone = () => structuredClone(docs);
  for (const mutate of [d => { delete d.facts.verification.third_keys; }, d => { d.facts.verification.third_keys[0].kid = 'other'; }, d => { d.facts.verification.third_keys[0].role = 'online'; }]) {
    const d = clone(); mutate(d); assert.equal(checkSlhMetadata(jwks, d).factsOk, false);
  }
  for (const mutate of [d => { d.inventory.inventory = 9; }, d => { d.inventory.algorithms = []; }, d => { d.inventory.keys.published = []; }, d => { d.inventory.keys.published[0].kid = 'other'; }, d => { d.inventory.keys.published[0].role = 'online'; }]) {
    const d = clone(); mutate(d); assert.equal(checkSlhMetadata(jwks, d).inventoryOk, false);
  }
  const d = clone(); d.didDoc.verificationMethod.push({ publicKeyJwk: { kty: 'AKP', alg: SLH_ALG, kid } });
  assert.equal(checkSlhMetadata(jwks, d).didOk, false);
});
