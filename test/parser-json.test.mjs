import assert from 'node:assert/strict';
import test from 'node:test';
import { parseStrictJson } from '../lib/strict-json.mjs';
import { fetchJson, queryDohTxt } from '../lib/verify.mjs';

const manifestUrl = 'https://example.test/manifest.json';
const manifestLimit = 4 * 1024 * 1024;

test('JSON node budget admits large manifests within the existing byte limit', async () => {
  const entries = Array.from({ length: 25_000 }, (_, i) => ({
    path: `/document-${i}`, type: 'application/json', len: 0, sha256: '0'.repeat(64),
  }));
  const text = JSON.stringify({ v: 1, entries });
  assert.ok(Buffer.byteLength(text) < manifestLimit);
  const result = await fetchJson(manifestUrl, {}, async () => new Response(text));
  assert.equal(result.json.entries.length, entries.length);
  assert.deepEqual(result.json.entries.at(-1), entries.at(-1));
});

test('dense numeric JSON arrays scale their node budget with their bytes', () => {
  const numbers = Array.from({ length: 100_001 }, (_, i) => i % 10);
  const text = JSON.stringify(numbers);
  assert.deepEqual(parseStrictJson(text, Buffer.byteLength(text)), numbers);
  for (const text of ['0', '[]', '[0]', '[0,0]', '[[],0]', '[[0]]']) {
    assert.deepEqual(parseStrictJson(text, text.length), JSON.parse(text));
  }
});

test('number parsing starts at the current offset and consumes valid numeric grammar only', () => {
  const text = '{"a":[0,-0,1,-3,0.125,-1.2e3,4E-2,6e+2,{"nested":12},true,null,"text",9]}';
  assert.deepEqual(parseStrictJson(text), JSON.parse(text));
  for (const text of ['x1', '[x1]', '01', '--1', '+1', '.1', '1.', '1e', 'NaN', 'Infinity', '1e999', '1x', '[1 2]', '[1,,2]', '[1,]']) {
    assert.throws(() => parseStrictJson(text), /Malformed JSON/, text);
  }
});

test('JSON byte and depth limits are distinct from malformed syntax', async () => {
  assert.throws(() => parseStrictJson('"é"', 3), { name: 'RangeError', message: 'JSON exceeds size limit' });
  const tooDeep = '['.repeat(66) + '0' + ']'.repeat(66);
  assert.throws(() => parseStrictJson(tooDeep), { name: 'RangeError', message: 'JSON exceeds complexity limit' });
  await assert.rejects(fetchJson(manifestUrl, {}, async () => new Response(tooDeep)), /JSON exceeds complexity limit/);
  await assert.rejects(fetchJson(manifestUrl, {}, async () => new Response('x')), /is not JSON/);
  await assert.rejects(fetchJson(manifestUrl, {}, async () => new Response(' '.repeat(manifestLimit + 1))), /longer than the 4194304 bytes/);
});

test('DoH byte and depth limits keep their diagnostic instead of becoming invalid JSON', async () => {
  const resolver = { name: 'offline', url: 'https://resolver.test/?name={name}' };
  const query = (text) => queryDohTxt('_candlefish-keys.example.test', resolver, async () => new Response(text));
  assert.match((await query(' '.repeat(256 * 1024 + 1))).error, /longer than the 262144 bytes/);
  assert.match((await query('['.repeat(66) + '0' + ']'.repeat(66))).error, /JSON exceeds complexity limit/);
  assert.equal((await query('x')).error, 'invalid JSON response');
});
