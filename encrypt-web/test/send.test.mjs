import assert from 'node:assert/strict';
import { test } from 'node:test';
import { addressIn } from '../src/keys.js';
import { ACCEPTED, isExposed, judge, LOGIN, REFUSED, UNKNOWN } from '../src/send.js';
import { createKey, readSigningKey } from '../src/sign.js';

// What the Java apps make of keys with and without addresses is compared in DeliveryTest.java.
test('reads only addresses written by a drop box', () => {
  for (const url of ['https://drop.example.org', 'http://192.0.2.7:8080/a/b', 'https://[2001:db8::1]', 'http://abc.onion/x']) {
    assert.equal(addressIn(`Dead drop box (${url})`), url);
  }
  for (const name of ['Dead drop box', 'Dead drop box (https://a.example)\n', ' Dead drop box (https://a.example)', 'Dead drop box (javascript:x)',
    'Dead drop box (https://u@a.example)', 'Dead drop box (https://a.example?q)', 'Dead drop box (https://a.example:0)', 'Dead drop box (https://)']) {
    assert.equal(addressIn(name), null, name);
  }
});

test('believes only a drop box that names the right key', () => {
  const print = 'AAAA BBBB';
  const cases = [
    [200, 'Received: The file was accepted and decrypted.\n', undefined, ACCEPTED], [200, '<html>Welcome', undefined, UNKNOWN],
    [200, '', undefined, UNKNOWN], [200, 'Received: AAAA BBBB\n', print, ACCEPTED], [200, 'Received: AAAA CCCC\n', print, UNKNOWN],
    [401, '', undefined, LOGIN], [404, '', print, REFUSED], [404, '', undefined, REFUSED], [413, 'Too large: 5 MB', undefined, REFUSED],
    [422, 'Rejected: no', undefined, REFUSED], [429, '', undefined, REFUSED], [503, 'Busy: x', undefined, REFUSED],
  ];
  for (const [status, text, fingerprint, expected] of cases) assert.equal(judge(status, text, fingerprint).status, expected, `${status} ${text}`);
  assert.match(judge(422, 'Rejected:\u202e a\nb', undefined).message, /It says: Rejected: a b$/);
  assert.ok(judge(500, 'x'.repeat(5000)).message.length < 500);
});

test('warns about plain connections only', () => {
  assert.deepEqual(['http://a.example', 'https://a.example', 'http://a.onion', 'http://127.0.0.1:8080'].map(isExposed), [true, false, false, false]);
});

test('separates the public key', async () => {
  const created = await createKey('Zoë', 'correct hörse');
  assert.equal(readSigningKey(created.privateKey).publicKey(), created.publicKey);
});
