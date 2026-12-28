import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { encrypt } from '../src/encrypt.js';
import { readKeys } from '../src/keys.js';
import { createKey, readSigningKey } from '../src/sign.js';

// Whether other programs accept these keys and signatures is tested in InteropTest.java.
const PASSPHRASE = 'correct hörse';
const created = await createKey('Zoë <zoe@example.org>', PASSPHRASE);
const key = readSigningKey(created.privateKey);

test('a new key can be read and unlocked', async () => {
  assert.equal(key.name, 'Zoë <zoe@example.org>');
  assert.equal(key.fingerprint, created.fingerprint);
  assert.match(created.publicKey, /^-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n/);
  assert.ok(await key.unlock(PASSPHRASE));
});

test('refuses a wrong passphrase', async () => {
  for (const wrong of ['', 'correct horse', `${PASSPHRASE} `]) await assert.rejects(key.unlock(wrong), /passphrase is wrong/);
});

test('refuses names and passphrases that are too short or too long', async () => {
  for (const [name, passphrase] of [['', PASSPHRASE], ['  ', PASSPHRASE], ['a\nb', PASSPHRASE], ['x'.repeat(101), PASSPHRASE], ['Zoë', 'short']]) {
    await assert.rejects(createKey(name, passphrase));
  }
});

test('refuses damaged keys', async () => {
  const lines = created.privateKey.split('\n');
  const data = Buffer.from(lines.slice(2, -2).join(''), 'base64');
  const wrap = (bytes) => ['-----BEGIN PGP PRIVATE KEY BLOCK-----', '', Buffer.from(bytes).toString('base64'),
    '-----END PGP PRIVATE KEY BLOCK-----'].join('\n');
  assert.ok(await readSigningKey(wrap(data)).unlock(PASSPHRASE));
  // The algorithm, the public part, and the locked private part.
  for (const at of [11, 50, 1000, 2670, 2700, 2750]) {
    const altered = Buffer.from(data);
    altered[at] ^= 1;
    await assert.rejects(async () => readSigningKey(wrap(altered)).unlock(PASSPHRASE), Error, `octet ${at}`);
  }
  for (const n of [0, 1, 20, 2000, 2760]) assert.throws(() => readSigningKey(wrap(data.subarray(0, n))), Error, `cut at ${n}`);
  assert.throws(() => readSigningKey(created.publicKey), /not an OpenPGP private key/);
});

test('signing adds the same size to every file', async () => {
  const signer = await key.unlock(PASSPHRASE);
  const size = async (recipient, n, s) => {
    let total = 0;
    for await (const part of encrypt(recipient, 'a', n, (async function* () { if (n) yield new Uint8Array(n); })(), s)) total += part.length;
    return total;
  };
  for (const recipient of readKeys(readFileSync(new URL('keys.asc', import.meta.url), 'utf8'))) {
    const [small, large] = [await size(recipient, 0, signer) - await size(recipient, 0), await size(recipient, 1000, signer) - await size(recipient, 1000)];
    assert.equal(small, large);
    assert.ok(small > 4741 && small < 5100, `${small}`);
  }
});
