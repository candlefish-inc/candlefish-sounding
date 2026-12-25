import assert from 'node:assert/strict';
import test from 'node:test';
import { parseDnsPins, queryDohTxt } from '../lib/verify.mjs';

const kid = Buffer.alloc(32, 7).toString('base64url');
const pin = `v=cf3-slh; manifest_slh=${kid}`;
const name = '_candlefish-keys.example.test';
const resolver = { name: 'offline', url: 'https://resolver.test/?name={name}' };
const query = (data) => queryDohTxt(name, resolver, async () => Response.json({
  Status: 0, AD: true, Answer: [{ name, type: 16, data }],
}));

test('DoH returns decoded TXT strings for quoted, split and unquoted presentation', async () => {
  for (const data of [pin, `"${pin}"`, `"v=cf3-" "slh; manifest_slh=${kid}"`, String.raw`"\118=cf3-slh; manifest_slh=${kid}"`]) {
    const result = await query(data);
    assert.equal(result.ok, true, data);
    assert.deepEqual(result.txtRecords, [pin]);
    assert.equal(result.pins.cf3Slh.manifest_slh, kid);
  }
});

test('decoded TXT content is never interpreted as another layer of presentation', async () => {
  for (const [data, decoded] of [
    [String.raw`"\092118=cf3-slh; manifest_slh=${kid}"`, String.raw`\118=cf3-slh; manifest_slh=${kid}`],
    [String.raw`"\034v=cf3-slh; manifest_slh=${kid}\034"`, `"${pin}"`],
  ]) {
    const result = await query(data);
    assert.equal(result.ok, false);
    assert.deepEqual(result.txtRecords, [decoded]);
    assert.equal(result.pins.cf3Slh, null);
    assert.match(result.error, /malformed TXT records/);
  }
});

test('public pin parser keeps raw presentation and decoded Node DNS arrays separate', () => {
  for (const raw of [pin, `"${pin}"`, `"v=cf3-" "slh; manifest_slh=${kid}"`, String.raw`"\118=cf3-slh; manifest_slh=${kid}"`]) {
    assert.equal(parseDnsPins([raw]).cf3Slh.manifest_slh, kid);
  }
  assert.equal(parseDnsPins([['v=cf3-', `slh; manifest_slh=${kid}`]]).cf3Slh.manifest_slh, kid);
  assert.equal(parseDnsPins([[String.raw`\118=cf3-slh; manifest_slh=${kid}`]]).cf3Slh, null);
  assert.equal(parseDnsPins([[`"${pin}"`]]).cf3Slh, null);
});

test('pin fields accept only ASCII space and tab as whitespace', async () => {
  assert.equal(parseDnsPins([[` \tv=cf3-slh\t;\tmanifest_slh=${kid}\t `]]).cf3Slh.manifest_slh, kid);
  assert.equal(parseDnsPins([` \t${pin}\r\n`]).cf3Slh.manifest_slh, kid);
  for (const whitespace of ['\u00a0', '\u2003', '\u2028', '\u2029', '\ufeff', '\v', '\f']) {
    for (const content of [`${whitespace}${pin}`, `${pin}${whitespace}`, `v=cf3-slh;${whitespace}manifest_slh=${kid}`]) {
      assert.equal(parseDnsPins([content]).cf3Slh, null, JSON.stringify(content));
      assert.equal((await query(`"${content}"`)).ok, false, JSON.stringify(content));
    }
  }
  for (const whitespace of ['\r', '\n']) {
    assert.equal(parseDnsPins([[`${pin}${whitespace}`]]).cf3Slh, null);
  }
});
