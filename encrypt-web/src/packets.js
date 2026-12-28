// The OpenPGP building blocks (RFC 9580) that encryption, public keys and private keys share.
import { sha1 } from '@noble/hashes/legacy.js';
import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { sha3_256, sha3_512 } from '@noble/hashes/sha3.js';
import { concat, number, Reader } from './bytes.js';

export const SIGNATURE = 2;
export const PUBLIC_KEY = 6;
export const USER_ID = 13;

export const HASHES = new Map([
  [8, { run: sha256, salt: 16 }],
  [9, { run: sha384, salt: 24 }],
  [10, { run: sha512, salt: 32 }],
  [12, { run: sha3_256, salt: 16 }],
  [14, { run: sha3_512, salt: 32 }],
]);

export const packet = (tag, ...body) => {
  const length = body.reduce((n, part) => n + part.length, 0);
  return concat(packetHeader(tag, length), ...body);
};
export const packetHeader = (tag, length) => concat([0xc0 | tag, 0xff], number(length, 4));

export function armor(kind, data) {
  let binary = '';
  for (let i = 0; i < data.length; i += 8192) binary += String.fromCharCode(...data.subarray(i, i + 8192));
  return [`-----BEGIN PGP ${kind} BLOCK-----`, '', ...btoa(binary).match(/.{1,64}/g),
    `-----END PGP ${kind} BLOCK-----`, ''].join('\n');
}

export function dearmor(block) {
  const lines = block.split(/\r?\n/).map((line) => line.trim());
  const start = lines.indexOf('', 1);
  // Armor headers such as "Comment:" end with an empty line. The optional checksum line starts with "=".
  const body = lines.slice(start < 0 ? 1 : start + 1, -1).filter((line) => line && !line.startsWith('='));
  try {
    return Uint8Array.from(atob(body.join('')), (c) => c.charCodeAt(0));
  } catch {
    throw new Error('The key text is damaged');
  }
}

export function packets(data) {
  const reader = new Reader(data);
  const found = [];
  while (reader.left) {
    const header = reader.number(1);
    if (!(header & 0x80)) throw new Error('This is not an OpenPGP key');
    let tag = header & 0x3f;
    let length;
    if (header & 0x40) {
      const first = reader.number(1);
      if (first >= 224 && first < 255) throw new Error('The key is damaged');
      length = first < 192 ? first : first === 255 ? reader.number(4) : (first - 192) * 256 + reader.number(1) + 192;
    } else {
      tag >>= 2;
      if ((header & 3) === 3) throw new Error('The key is damaged');
      length = reader.number(1 << (header & 3));
    }
    found.push({ tag, body: reader.bytes(length) });
  }
  return found;
}

/** Reads the public part of a key. */
export function readKey(body) {
  const reader = new Reader(body);
  const version = reader.number(1);
  if (version !== 4 && version !== 6) throw new Error(`Keys of version ${version} are not supported`);
  const created = reader.number(4);
  const algorithm = reader.number(1);
  if (version === 6 && reader.number(4) !== reader.left) throw new Error('The key is damaged');
  const material = reader.bytes(reader.left);
  const hashed = concat(version === 6 ? [0x9b] : [0x99], number(body.length, version === 6 ? 4 : 2), body);
  return { version, created, algorithm, material, hashed, fingerprint: version === 6 ? sha256(hashed) : sha1(hashed) };
}

export function group(fingerprint) {
  const hex = Array.from(fingerprint, (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  return hex.match(/.{4}/g).join(' ');
}
