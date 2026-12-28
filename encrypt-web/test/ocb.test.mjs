import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ocb } from '../src/ocb.js';

const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));

test('matches the vectors of RFC 7253, appendix A', () => {
  const { encrypt } = ocb(hex('000102030405060708090A0B0C0D0E0F'));
  for (const [nonce, aad, plain, expected] of [
    ['BBAA99887766554433221100', '', '', '785407BFFFC8AD9EDCC5520AC9111EE6'],
    ['BBAA99887766554433221101', '0001020304050607', '0001020304050607', '6820B3657B6F615A5725BDA0D3B4EB3A257C9AF1F8F03009'],
    ['BBAA99887766554433221104', '000102030405060708090A0B0C0D0E0F', '000102030405060708090A0B0C0D0E0F',
      '571D535B60B277188BE5147170A9A22C3AD7A4FF3835B8C5701C1CCEC8FC3358'],
  ]) {
    assert.equal(Buffer.from(encrypt(hex(nonce), hex(aad), hex(plain))).toString('hex').toUpperCase(), expected);
  }
});

test('matches OpenSSL for every length around the block size', async () => {
  const { createCipheriv, randomBytes } = await import('node:crypto');
  for (let n = 0; n < 100; n++) {
    const [key, nonce, aad, plain] = [randomBytes(32), randomBytes(15), randomBytes((n * 7) % 50), randomBytes(n)];
    const cipher = createCipheriv('aes-256-ocb', key, nonce, { authTagLength: 16 });
    cipher.setAAD(aad);
    const expected = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
    const { encrypt, decrypt } = ocb(new Uint8Array(key));
    const [n8, a8] = [new Uint8Array(nonce), new Uint8Array(aad)];
    assert.deepEqual(Buffer.from(encrypt(n8, a8, new Uint8Array(plain))), expected);
    assert.deepEqual(Buffer.from(decrypt(n8, a8, new Uint8Array(expected))), plain);
    const altered = new Uint8Array(expected);
    altered[(n * 5) % altered.length] ^= 1;
    assert.equal(decrypt(n8, a8, altered), null);
  }
});
