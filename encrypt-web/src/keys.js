// Reads OpenPGP public keys (RFC 9580, RFC 9980) of the three kinds a drop box publishes.
import { ed25519 } from '@noble/curves/ed25519.js';
import { ed448 } from '@noble/curves/ed448.js';
import { sha1 } from '@noble/hashes/legacy.js';
import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { sha3_256, sha3_512 } from '@noble/hashes/sha3.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { concat, number, Reader } from './bytes.js';

export const MLKEM768_X25519 = 35;
export const MLKEM1024_X448 = 36;
export const ECDH = 18;

const PUBLIC_KEY = 6;
const USER_ID = 13;
const SUBKEY = 14;
const SIGNATURE = 2;

const NAMES = new Map([
  [MLKEM1024_X448, 'ML-KEM-1024+X448'],
  [MLKEM768_X25519, 'ML-KEM-768+X25519'],
  [ECDH, 'Curve25519 (not post-quantum)'],
]);
/** The strongest first. */
const ORDER = [...NAMES.keys()];

const HASHES = new Map([
  [8, { run: sha256, salt: 16 }],
  [9, { run: sha384, salt: 24 }],
  [10, { run: sha512, salt: 32 }],
  [12, { run: sha3_256, salt: 16 }],
  [14, { run: sha3_512, salt: 32 }],
]);

const ED25519_OID = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];
const CURVE25519_OID = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01];
const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

function dearmor(block) {
  const lines = block.split(/\r?\n/).map((line) => line.trim());
  const start = lines.indexOf('', 1);
  // Armor headers such as "Comment:" end with an empty line. The optional checksum line starts with "=".
  const body = lines.slice(start < 0 ? 1 : start + 1, -1).filter((line) => line && !line.startsWith('='));
  try {
    return Uint8Array.from(atob(body.join('')), (c) => c.charCodeAt(0));
  } catch {
    throw new Error('The public key text is damaged');
  }
}

function packets(data) {
  const reader = new Reader(data);
  const found = [];
  while (reader.left) {
    const header = reader.number(1);
    if (!(header & 0x80)) throw new Error('This is not an OpenPGP public key');
    let tag = header & 0x3f;
    let length;
    if (header & 0x40) {
      const first = reader.number(1);
      if (first >= 224 && first < 255) throw new Error('The public key is damaged');
      length = first < 192 ? first : first === 255 ? reader.number(4) : (first - 192) * 256 + reader.number(1) + 192;
    } else {
      tag >>= 2;
      if ((header & 3) === 3) throw new Error('The public key is damaged');
      length = reader.number(1 << (header & 3));
    }
    found.push({ tag, body: reader.bytes(length) });
  }
  return found;
}

function readKey(body) {
  const reader = new Reader(body);
  const version = reader.number(1);
  if (version !== 4 && version !== 6) throw new Error(`Keys of version ${version} are not supported`);
  const created = reader.number(4);
  const algorithm = reader.number(1);
  if (version === 6 && reader.number(4) !== reader.left) throw new Error('The public key is damaged');
  const material = reader.bytes(reader.left);
  const hashed = concat(version === 6 ? [0x9b] : [0x99], number(body.length, version === 6 ? 4 : 2), body);
  return { version, created, algorithm, material, hashed, fingerprint: version === 6 ? sha256(hashed) : sha1(hashed) };
}

function subpackets(data) {
  const reader = new Reader(data);
  const found = new Map();
  while (reader.left) {
    const first = reader.number(1);
    const length = first < 192 ? first : first === 255 ? reader.number(4) : (first - 192) * 256 + reader.number(1) + 192;
    const body = reader.bytes(length);
    if (!body.length) throw new Error('The public key is damaged');
    const type = body[0] & 0x7f;
    // Unknown critical subpackets make a signature invalid.
    if (body[0] & 0x80 && !KNOWN.has(type)) return null;
    found.set(type, body.subarray(1));
  }
  return found;
}
const SIGNATURE_CREATED = 2;
const SIGNATURE_EXPIRES = 3;
const KEY_EXPIRES = 9;
const KEY_FLAGS = 27;
// Those above, and others that do not restrict what a key may be used for: preferences, issuer, primary user ID...
const KNOWN = new Set([2, 3, 9, 11, 16, 21, 22, 23, 25, 27, 30, 32, 33, 34, 39]);

function readSignature(body) {
  const reader = new Reader(body);
  const version = reader.number(1);
  if (version !== 4 && version !== 6) return null;
  const type = reader.number(1);
  const algorithm = reader.number(1);
  const hash = HASHES.get(reader.number(1));
  const size = version === 6 ? 4 : 2;
  const hashedArea = reader.bytes(reader.number(size));
  const prefix = body.subarray(0, reader.at);
  reader.bytes(reader.number(size));
  reader.bytes(2);
  const salt = version === 6 ? reader.bytes(reader.number(1)) : new Uint8Array(0);
  const values = reader.bytes(reader.left);
  return { version, type, algorithm, hash, info: subpackets(hashedArea), prefix, salt, values };
}

function verifies(signature, primary, ...signed) {
  const { version, algorithm, hash, prefix, salt, values } = signature;
  if (version !== primary.version || algorithm !== primary.algorithm || !hash) return false;
  if (version === 6 && salt.length !== hash.salt) return false;
  const digest = hash.run(concat(salt, ...signed, prefix, [version, 0xff], number(prefix.length, 4)));
  const key = new Reader(primary.material);
  const value = new Reader(values);
  try {
    switch (algorithm) {
      case 31: {
        const classic = ed448.verify(value.bytes(114), digest, key.bytes(57));
        return ml_dsa87.verify(value.bytes(value.left), digest, key.bytes(key.left)) && classic;
      }
      case 30: {
        const classic = ed25519.verify(value.bytes(64), digest, key.bytes(32));
        return ml_dsa65.verify(value.bytes(value.left), digest, key.bytes(key.left)) && classic;
      }
      case 27:
        return ed25519.verify(value.bytes(value.left), digest, key.bytes(key.left));
      case 22: {
        if (!same(key.bytes(key.number(1)), ED25519_OID)) return false;
        const point = key.mpi(33);
        return point[0] === 0x40 && ed25519.verify(concat(value.mpi(32), value.mpi(32)), digest, point.subarray(1));
      }
      default:
        return false;
    }
  } catch {
    return false;
  }
}

/** The newest valid signature decides, and it must say that the key has not expired. */
function current(signatures, keyCreated, now) {
  const time = (s, type) => (s.info.has(type) ? new Reader(s.info.get(type)).number(4) : 0);
  const [newest] = signatures
    .filter((s) => s.info?.has(SIGNATURE_CREATED) && time(s, SIGNATURE_CREATED) <= now)
    .sort((a, b) => time(b, SIGNATURE_CREATED) - time(a, SIGNATURE_CREATED));
  if (!newest) return null;
  const signatureLife = time(newest, SIGNATURE_EXPIRES);
  const keyLife = time(newest, KEY_EXPIRES);
  if (signatureLife && time(newest, SIGNATURE_CREATED) + signatureLife <= now) return null;
  if (keyLife && keyCreated + keyLife <= now) return null;
  return newest;
}

function readCertificate(data, now) {
  const all = packets(data);
  if (all[0]?.tag !== PUBLIC_KEY) throw new Error('This is not an OpenPGP public key');
  const primary = readKey(all[0].body);
  const owner = []; // Valid signatures about the primary key itself.
  const subkeys = [];
  let user = null;
  let subkey = null;
  for (const { tag, body } of all.slice(1)) {
    if (tag === USER_ID) {
      user = concat([0xb4], number(body.length, 4), body);
      subkey = null;
    } else if (tag === SUBKEY) {
      subkey = { key: readKey(body), bindings: [] };
      subkeys.push(subkey);
      user = null;
    } else if (tag === SIGNATURE) {
      const signature = readSignature(body);
      if (!signature) continue;
      // Not worth verifying: whoever could add a false revocation could also swap the whole key.
      if (signature.type === 0x20) throw new Error('This public key has been revoked by its owner');
      if (signature.type === 0x28 && subkey) subkey.revoked = true;
      if (signature.type === 0x18 && subkey && NAMES.has(subkey.key.algorithm)) {
        if (verifies(signature, primary, primary.hashed, subkey.key.hashed)) subkey.bindings.push(signature);
      } else if (signature.type === 0x1f && !subkey && !user) {
        if (verifies(signature, primary, primary.hashed)) owner.push(signature);
      } else if (signature.type >= 0x10 && signature.type <= 0x13 && user) {
        if (verifies(signature, primary, primary.hashed, user)) owner.push(signature);
      }
    } else if (tag === PUBLIC_KEY) {
      throw new Error('The public key is damaged');
    }
  }
  if (!current(owner, primary.created, now)) return null;
  for (const { key, bindings, revoked } of subkeys) {
    const binding = current(bindings, key.created, now);
    const flags = binding?.info.get(KEY_FLAGS)?.[0] ?? 0;
    if (!revoked && flags & 0x0c && key.version === primary.version) {
      return { ...encryptionKey(key), description: NAMES.get(key.algorithm), fingerprint: group(primary.fingerprint) };
    }
  }
  return null;
}

function encryptionKey(key) {
  const reader = new Reader(key.material);
  const base = { version: key.version, algorithm: key.algorithm, subkeyFingerprint: key.fingerprint };
  if (key.algorithm === ECDH) {
    if (key.version !== 4 || !same(reader.bytes(reader.number(1)), CURVE25519_OID)) {
      throw new Error('This kind of public key is not supported');
    }
    const point = reader.mpi(33);
    const kdf = reader.bytes(reader.number(1));
    reader.end();
    const hash = HASHES.get(kdf[1]);
    const wrapBits = { 7: 16, 8: 24, 9: 32 }[kdf[2]];
    if (point[0] !== 0x40 || kdf.length !== 3 || kdf[0] !== 1 || !hash || !wrapBits) {
      throw new Error('This kind of public key is not supported');
    }
    return { ...base, ecc: point.subarray(1), kdf, hash: hash.run, wrapBytes: wrapBits };
  }
  if (key.version !== 6) throw new Error('This kind of public key is not supported');
  const high = key.algorithm === MLKEM1024_X448;
  const ecc = reader.bytes(high ? 56 : 32);
  const mlkem = reader.bytes(high ? 1568 : 1184);
  reader.end();
  return { ...base, ecc, mlkem };
}

function group(fingerprint) {
  const hex = Array.from(fingerprint, (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  return hex.match(/.{4}/g).join(' ');
}

/** Reads all usable public keys in the text, the strongest first. */
export function readKeys(armored, now = Math.floor(Date.now() / 1000)) {
  const blocks = armored.match(/-----BEGIN PGP PUBLIC KEY BLOCK-----[^]*?-----END PGP PUBLIC KEY BLOCK-----/g) ?? [];
  const found = blocks.map((block) => readCertificate(dearmor(block), now)).filter(Boolean);
  if (!found.length) throw new Error('No usable OpenPGP public key found');
  return found.sort((a, b) => ORDER.indexOf(a.algorithm) - ORDER.indexOf(b.algorithm));
}
