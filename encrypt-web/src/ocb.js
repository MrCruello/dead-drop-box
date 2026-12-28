// AES-OCB (RFC 7253) with a 128-bit tag, as OpenPGP uses it.
import { ecb } from '@noble/ciphers/aes.js';

function double(block) {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = (block[i] << 1) | (block[i + 1] >> 7);
  out[15] ^= (block[0] >> 7) * 0x87;
  return out;
}

function xor(target, at, block) {
  for (let i = 0; i < 16; i++) target[at + i] ^= block[i];
}

const trailingZeros = (n) => 31 - Math.clz32(n & -n);

export function ocb(key) {
  // The library allows one encryption for each instance.
  const aes = () => ecb(key, { disablePadding: true });
  const blocks = (data) => aes().encrypt(data);
  const star = blocks(new Uint8Array(16));
  const dollar = double(star);
  const table = [double(dollar)];
  const l = (i) => {
    while (table.length <= i) table.push(double(table[table.length - 1]));
    return table[i];
  };

  function hash(aad) {
    const sum = new Uint8Array(16);
    const offset = new Uint8Array(16);
    const full = Math.floor(aad.length / 16);
    for (let i = 0; i < full; i++) {
      xor(offset, 0, l(trailingZeros(i + 1)));
      const block = aad.slice(i * 16, i * 16 + 16);
      xor(block, 0, offset);
      xor(sum, 0, blocks(block));
    }
    if (aad.length % 16) {
      xor(offset, 0, star);
      const block = new Uint8Array(16);
      block.set(aad.subarray(full * 16));
      block[aad.length % 16] = 0x80;
      xor(block, 0, offset);
      xor(sum, 0, blocks(block));
    }
    return sum;
  }

  function firstOffset(nonce) {
    if (nonce.length > 15) throw new Error('wrong nonce length');
    const block = new Uint8Array(16);
    block[15 - nonce.length] = 1;
    block.set(nonce, 16 - nonce.length);
    const bottom = block[15] & 63;
    block[15] &= 192;
    const top = blocks(block);
    const stretch = new Uint8Array(25);
    stretch.set(top);
    for (let i = 0; i < 8; i++) stretch[16 + i] = top[i] ^ top[i + 1];
    const offset = new Uint8Array(16);
    const skip = bottom >> 3;
    const shift = bottom & 7;
    for (let i = 0; i < 16; i++) offset[i] = (stretch[skip + i] << shift) | (stretch[skip + i + 1] >> (8 - shift));
    return offset;
  }

  /** Returns the ciphertext followed by the tag. */
  function encrypt(nonce, aad, plain) {
    const offset = firstOffset(nonce);
    const checksum = new Uint8Array(16);
    const full = Math.floor(plain.length / 16);
    const rest = plain.length % 16;
    const out = new Uint8Array(plain.length + 16);

    // All blocks go through AES in one call, which is much faster than one at a time.
    const offsets = new Uint8Array(full * 16);
    const masked = plain.slice(0, full * 16);
    for (let i = 0; i < full; i++) {
      xor(offset, 0, l(trailingZeros(i + 1)));
      offsets.set(offset, i * 16);
    }
    for (let i = 0; i < masked.length; i++) {
      checksum[i & 15] ^= masked[i];
      masked[i] ^= offsets[i];
    }
    if (full) {
      const encrypted = blocks(masked);
      for (let i = 0; i < encrypted.length; i++) out[i] = encrypted[i] ^ offsets[i];
    }
    if (rest) {
      xor(offset, 0, star);
      const pad = blocks(offset);
      for (let i = 0; i < rest; i++) {
        const b = plain[full * 16 + i];
        checksum[i] ^= b;
        out[full * 16 + i] = b ^ pad[i];
      }
      checksum[rest] ^= 0x80;
    }
    xor(checksum, 0, offset);
    xor(checksum, 0, dollar);
    const tag = blocks(checksum);
    xor(tag, 0, hash(aad));
    out.set(tag, plain.length);
    return out;
  }

  /** Returns the plaintext, or null when the key is wrong or the data was changed. For small data. */
  function decrypt(nonce, aad, data) {
    if (data.length < 16) return null;
    const plain = data.slice(0, -16);
    const full = Math.floor(plain.length / 16);
    const offset = firstOffset(nonce);
    for (let i = 0; i < full; i++) {
      xor(offset, 0, l(trailingZeros(i + 1)));
      const block = plain.slice(i * 16, i * 16 + 16);
      xor(block, 0, offset);
      const clear = aes().decrypt(block);
      xor(clear, 0, offset);
      plain.set(clear, i * 16);
    }
    if (plain.length % 16) {
      xor(offset, 0, star);
      const pad = blocks(offset);
      for (let i = full * 16; i < plain.length; i++) plain[i] ^= pad[i % 16];
    }
    // The same plaintext encrypts to the same data, so this checks the tag as well.
    const again = encrypt(nonce, aad, plain);
    return again.reduce((difference, b, i) => difference | (b ^ data[i]), 0) ? null : plain;
  }

  return { encrypt, decrypt };
}
