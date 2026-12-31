import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { encrypt, shorten } from '../src/encrypt.js';
import { readKeys } from '../src/keys.js';

// Public keys 1 and 2, the retired key 3, and key 4 of drop boxes that were created for this test and thrown away.
const all = readFileSync(new URL('keys.asc', import.meta.url), 'utf8');
const BLOCK = /-----BEGIN[^]*?-----END PGP PUBLIC KEY BLOCK-----/g;
const blocks = all.match(BLOCK);
const decode = (block) => Buffer.from(block.split('\n').map((l) => l.trim())
  .filter((l) => l && !l.startsWith('-') && !l.startsWith('=')).join(''), 'base64');
const encode = (data) => '-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: test\n\n'
  + `${Buffer.from(data).toString('base64')}\n-----END PGP PUBLIC KEY BLOCK-----`;

/** Splits into whole packets with their positions; the fixtures only use new or old headers with known lengths. */
function split(data) {
  const found = [];
  for (let at = 0; at < data.length;) {
    const start = at;
    const header = data[at++];
    let length;
    if (header & 0x40) {
      const first = data[at++];
      if (first < 192) length = first;
      else if (first === 255) length = data.readUInt32BE((at += 4) - 4);
      else length = (first - 192) * 256 + data[at++] + 192;
    } else {
      const size = 1 << (header & 3);
      length = data.readUIntBE(at, size);
      at += size;
    }
    found.push({ tag: header & 0x40 ? header & 63 : (header & 63) >> 2, whole: data.subarray(start, at + length), body: at, end: at + length });
    at += length;
  }
  return found;
}

test('lists the strongest key first, whatever the order', () => {
  const names = ['ML-KEM-1024+X448', 'ML-KEM-768+X25519', 'P-521 (not post-quantum)', 'Curve25519 (not post-quantum)'];
  assert.deepEqual(readKeys(all).map((k) => k.description), names);
  assert.deepEqual(readKeys([...blocks].reverse().join('\r\n')).map((k) => k.description), names);
  assert.deepEqual(readKeys(all).map((k) => Boolean(k.warning)), [false, false, false, true]);
  assert.match(readKeys(all)[0].fingerprint, /^([0-9A-F]{4} ){15}[0-9A-F]{4}$/);
});

test('refuses anything else', () => {
  for (const text of ['', 'nonsense', '-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!\n-----END PGP PUBLIC KEY BLOCK-----',
    encode([]), encode([1, 2, 3]), encode([0xc6, 255, 255, 255, 255, 255])]) {
    assert.throws(() => readKeys(text), Error);
  }
});

test('refuses keys from the future', () => {
  assert.throws(() => readKeys(all, 1), /No usable/);
});

test('an altered key is refused or still the same key', () => {
  for (const block of blocks) {
    const data = decode(block);
    const [original] = readKeys(block);
    const packets = split(data);
    const places = packets.flatMap(({ body, end }) =>
      [0, 1, 5, 8, 12, 20, 40, 60, Math.floor((end - body) / 2), end - body - 1].map((n) => body + n).filter((n) => n < end));
    let refused = 0;
    for (const place of places) {
      const altered = Buffer.from(data);
      altered[place] ^= 1;
      let found;
      try {
        [found] = readKeys(encode(altered));
      } catch {
        refused++;
        continue;
      }
      // Changes outside the signed parts, or in the signing subkey that this program does not use.
      assert.deepEqual(found, original, `octet ${place}`);
    }
    assert.ok(refused >= 15, `${refused} of ${places.length} refused`);
    for (let n = 0; n < data.length; n += Math.ceil(data.length / 20)) {
      assert.throws(() => readKeys(encode(data.subarray(0, n))), Error, `cut at ${n}`);
    }
  }
});

test('refuses an encryption key moved over from another owner', () => {
  // Someone who swaps only the encryption subkey, with its own valid signature, must not succeed.
  const [mine, other] = [split(decode(blocks[0])), split(decode(blocks[1]))];
  const primary = mine.slice(0, mine.findIndex((p) => p.tag === 14));
  const foreign = other.slice(other.findIndex((p) => p.tag === 14));
  assert.throws(() => readKeys(encode(Buffer.concat([...primary, ...foreign].map((p) => p.whole)))), /No usable/);
});

for (const [index, algorithm] of [[2, 22], [3, 19]]) test(`refuses revoked keys, algorithm ${algorithm}`, () => {
  const data = decode(blocks[index]);
  const [primary, ...rest] = split(data).map((p) => p.whole);
  const revocation = Buffer.from([0xc2, 10, 4, 0x20, algorithm, 8, 0, 0, 0, 0, 0, 0]);
  assert.throws(() => readKeys(encode(Buffer.concat([primary, revocation, ...rest]))), /revoked/);
  const subkey = Buffer.from([0xc2, 10, 4, 0x28, algorithm, 8, 0, 0, 0, 0, 0, 0]);
  assert.throws(() => readKeys(encode(Buffer.concat([primary, ...rest, subkey]))), /No usable/);
});

test('long names keep their extension', () => {
  assert.equal(shorten('report.pdf'), 'report.pdf');
  const long = shorten(`${'é'.repeat(300)}.pdf`);
  assert.ok(long.endsWith('é.pdf') && Buffer.byteLength(long) <= 150);
});

test('notices a file that changes while it is read', async () => {
  for (const key of readKeys(all)) {
    for (const actual of [5, 15]) {
      await assert.rejects(async () => {
        for await (const _ of encrypt(key, 'a', 10, (async function* () { yield new Uint8Array(actual); })()));
      }, /changed/);
    }
  }
});
