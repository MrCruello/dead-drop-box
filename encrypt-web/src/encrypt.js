// Encrypts a file as an OpenPGP message (RFC 9580, RFC 9980) to one public key.
import { aeskw, cfb } from '@noble/ciphers/aes.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { x448 } from '@noble/curves/ed448.js';
import { p521 } from '@noble/curves/nist.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha1 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { ml_kem1024, ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { concat, number, random, text } from './bytes.js';
import { ECDH, MLKEM1024_X448 } from './keys.js';
import { ocb } from './ocb.js';
import { packet, packetHeader } from './packets.js';

const AES_256 = 9;
const OCB = 2;
/** Chunks of 2^(12+6) octets: 256 KiB. */
const CHUNK_BITS = 12;
export const CHUNK = 2 ** (CHUNK_BITS + 6);
/** Some OpenPGP programs read packet lengths as signed 32-bit numbers. */
const MAX_PACKET = 2 ** 31 - 1;
const MAX_NAME = 150;

function ephemeral(curve, theirs) {
  const secret = random(curve === x448 ? 56 : 32);
  // Throws when the public key would give a predictable result.
  return { share: curve.getSharedSecret(secret, theirs), point: curve.getPublicKey(secret) };
}

function pkeskV6(key, sessionKey) {
  const high = key.algorithm === MLKEM1024_X448;
  const { share, point } = ephemeral(high ? x448 : x25519, key.ecc);
  const { cipherText, sharedSecret } = (high ? ml_kem1024 : ml_kem768).encapsulate(key.mlkem);
  const domain = text('OpenPGPCompositeKDFv1');
  const wrapKey = sha3_256(concat(sharedSecret, share, point, key.ecc, [key.algorithm], domain, [domain.length]));
  const wrapped = aeskw(wrapKey).encrypt(sessionKey);
  return packet(1, [6, key.subkeyFingerprint.length + 1, 6], key.subkeyFingerprint, [key.algorithm],
    point, cipherText, [wrapped.length], wrapped);
}

/** @returns the shared secret, and the point as an OpenPGP number: its length in bits, then a prefix and the coordinates */
function agree({ curve, ecc }) {
  if (curve !== p521) {
    const { share, point } = ephemeral(curve, ecc);
    return { share, point: concat(number(263, 2), [0x40], point) };
  }
  const secret = p521.utils.randomSecretKey();
  // Throws when their point is not on the curve. The x coordinate, behind one octet for the sign, keeps leading zeros.
  const share = p521.getSharedSecret(secret, ecc).subarray(1);
  return { share, point: concat(number(1059, 2), p521.getPublicKey(secret, false)) };
}

function pkeskV3(key, sessionKey) {
  const { share, point } = agree(key);
  const wrapKey = key.hash(concat([0, 0, 0, 1], share, [key.oid.length], key.oid, [ECDH], [key.kdf.length], key.kdf,
    text('Anonymous Sender    '), key.subkeyFingerprint)).subarray(0, key.wrapBytes);
  const checksum = sessionKey.reduce((sum, b) => (sum + b) % 65536, 0);
  const plain = concat([AES_256], sessionKey, number(checksum, 2));
  const pad = 8 - (plain.length % 8);
  const wrapped = aeskw(wrapKey).encrypt(concat(plain, new Uint8Array(pad).fill(pad)));
  return packet(1, [3], key.subkeyFingerprint.subarray(12), [ECDH], point, [wrapped.length], wrapped);
}

/** The first octets of the literal data packet, before the file content. */
function literalHeader(name, size) {
  const encoded = text(shorten(name));
  const fields = concat([0x62, encoded.length], encoded, number(0, 4));
  return concat(packetHeader(11, fields.length + size), fields);
}

/** Shortens to a byte limit while keeping the extension. */
export function shorten(name) {
  const base = name.toWellFormed ? name.toWellFormed() : name;
  const dot = base.lastIndexOf('.');
  const extension = dot > 0 && base.length - dot <= 12 ? base.slice(dot) : '';
  const stem = [...base.slice(0, base.length - extension.length)];
  while (stem.length && text(stem.join('') + extension).length > MAX_NAME) stem.pop();
  return stem.join('') + extension;
}

/** Groups arriving data into pieces of exactly `size` octets; only the last may be shorter. */
async function* pieces(first, source, size) {
  let buffer = new Uint8Array(size);
  let used = 0;
  async function* all() {
    yield first;
    yield* source;
  }
  for await (let data of all()) {
    while (data.length) {
      const n = Math.min(size - used, data.length);
      buffer.set(data.subarray(0, n), used);
      used += n;
      data = data.subarray(n);
      if (used === size) {
        yield buffer;
        buffer = new Uint8Array(size);
        used = 0;
      }
    }
  }
  if (used) yield buffer.subarray(0, used);
}

async function* seipdV2(sessionKey, header, source, size) {
  const info = new Uint8Array([0xc0 | 18, 2, AES_256, OCB, CHUNK_BITS]);
  const salt = random(32);
  const derived = hkdf(sha256, sessionKey, salt, info, 32 + 7);
  const { encrypt } = ocb(derived.subarray(0, 32));
  const nonce = (index) => concat(derived.subarray(32), number(index, 8));
  const total = header.length + size;
  const chunks = Math.ceil(total / CHUNK);
  yield concat(packetHeader(18, 4 + 32 + total + (chunks + 1) * 16), info.subarray(1), salt);
  let index = 0;
  for await (const piece of pieces(header, source, CHUNK)) yield encrypt(nonce(index++), info, piece);
  yield encrypt(nonce(index), concat(info, number(total, 8)), new Uint8Array(0));
}

async function* seipdV1(sessionKey, header, source, size) {
  const start = random(16);
  const prefix = concat(start, start.subarray(14));
  const mdc = sha1.create();
  yield concat(packetHeader(18, 1 + prefix.length + header.length + size + 22), [1]);
  async function* plain() {
    mdc.update(prefix).update(header);
    yield header;
    for await (const data of source) {
      mdc.update(data);
      yield data;
    }
    mdc.update(new Uint8Array([0xd3, 0x14]));
    yield concat([0xd3, 0x14], mdc.digest());
  }
  // CFB continues across pieces by starting each one from the previous ciphertext block.
  let previous = new Uint8Array(16);
  for await (const piece of pieces(prefix, plain(), CHUNK)) {
    const encrypted = cfb(sessionKey, previous).encrypt(piece);
    previous = encrypted.slice(-16);
    yield encrypted;
  }
}

/**
 * Yields the encrypted message in parts.
 * @param key one of the results of readKeys
 * @param source async iterable of Uint8Array with exactly `size` octets in total
 * @param signer result of unlock, signs the file inside the encryption; optional
 */
export async function* encrypt(key, name, size, source, signer) {
  const signature = signer?.start(key.primary);
  const header = concat(signature?.announcement ?? [], literalHeader(name, size));
  const signatureSize = signature?.size ?? 0;
  if (size + size / 4096 + 8192 > MAX_PACKET) throw new Error('This page can encrypt files up to 2 GB. Use another Dead Drop app');
  async function* counted() {
    let seen = 0;
    for await (const data of source) {
      seen += data.length;
      signature?.update(data);
      yield data;
    }
    if (seen !== size) throw new Error('The file changed while it was being read');
    if (signature) yield signature.finish();
  }
  const sessionKey = random(32);
  if (key.version === 6) {
    yield pkeskV6(key, sessionKey);
    yield* seipdV2(sessionKey, header, counted(), size + signatureSize);
  } else {
    yield pkeskV3(key, sessionKey);
    yield* seipdV1(sessionKey, header, counted(), size + signatureSize);
  }
}
