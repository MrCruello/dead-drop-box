// Creates and unlocks a sender's private key, and signs files with it (RFC 9580, RFC 9980).
import { ed448 } from '@noble/curves/ed448.js';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { concat, number, random, Reader, text } from './bytes.js';
import { ocb } from './ocb.js';
import { armor, dearmor, group, packet, packets, PUBLIC_KEY, readKey, SIGNATURE, USER_ID } from './packets.js';

export const MIN_PASSPHRASE = 8;
const MAX_NAME = 100;
const ONE_PASS_SIGNATURE = 4;
const SECRET_KEY = 5;
const MLDSA87_ED448 = 31;
const SHA512 = 10;
const SALT = 32;
const ED448_KEY = 57;
const PUBLIC_SIZE = ED448_KEY + 2592;
const SEED = 32;
const SIGNATURE_SIZE = 114 + 4627;

const AES_256 = 9;
const OCB = 2;
const LOCKED = 253;
const ARGON2 = 4;
/** RFC 9106's second recommendation: 64 MiB. The same as in the Java apps. */
const PASSES = 3;
const LANES = 4;
const MEMORY = 16;
/** 1 GiB. More than that fails in browsers. */
const MAX_MEMORY = 20;

const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const now = () => Math.floor(Date.now() / 1000);
const subpacket = (type, ...body) => {
  const content = concat([type], ...body);
  return concat([content.length], content);
};
const CRITICAL = 0x80;
const created = (time) => subpacket(CRITICAL | 2, number(time, 4));
const issuer = (key) => subpacket(33, [6], key.fingerprint);

/** Signs whatever is fed into the hash. The signature always has the same size. */
function begin(key, secret, type, facts) {
  const hashed = concat(...facts);
  const prefix = concat([6, type, MLDSA87_ED448, SHA512], number(hashed.length, 4), hashed);
  const salt = random(SALT);
  const hash = sha512.create().update(salt);
  const size = prefix.length + 4 + 2 + 1 + SALT + SIGNATURE_SIZE;
  return {
    size: size + 6,
    announcement: packet(ONE_PASS_SIGNATURE, [6, type, SHA512, MLDSA87_ED448, SALT], salt, key.fingerprint, [1]),
    update: (data) => hash.update(data),
    finish() {
      const digest = hash.update(prefix).update(concat([6, 0xff], number(prefix.length, 4))).digest();
      return packet(SIGNATURE, prefix, number(0, 4), digest.subarray(0, 2), [SALT], salt,
        ed448.sign(digest, secret.ed448), ml_dsa87.sign(digest, secret.mldsa));
    },
  };
}

function expand(ed448Secret, seed) {
  const pair = ml_dsa87.keygen(seed);
  return { ed448: ed448Secret, mldsa: pair.secretKey, material: concat(ed448.getPublicKey(ed448Secret), pair.publicKey) };
}

async function lockingKey(passphrase, salt, passes, lanes, memory) {
  const secret = await argon2idAsync(text(passphrase), salt, { t: passes, p: lanes, m: 2 ** memory, dkLen: 32, maxmem: 2 ** 31 });
  return hkdf(sha256, secret, undefined, new Uint8Array([0xc0 | SECRET_KEY, 6, AES_256, OCB]), 32);
}

/**
 * Creates a key that can only sign: ML-DSA-87+Ed448, locked with Argon2id and AES-256.
 * @return the texts of the private and the public key, and the fingerprint
 */
export async function createKey(name, passphrase) {
  const owner = name.trim();
  if (!owner || owner.length > MAX_NAME || /[\p{Cc}\p{Cs}]/u.test(owner)) {
    throw new Error(`Enter a name of up to ${MAX_NAME} characters`);
  }
  if (passphrase.length < MIN_PASSPHRASE) throw new Error(`The passphrase needs at least ${MIN_PASSPHRASE} characters`);
  const [ed448Secret, seed] = [random(ED448_KEY), random(SEED)];
  const secret = expand(ed448Secret, seed);
  const time = now();
  const body = concat([6], number(time, 4), [MLDSA87_ED448], number(PUBLIC_SIZE, 4), secret.material);
  const key = readKey(body);

  const certify = (type, facts, ...signed) => {
    const signature = begin(key, secret, type, facts);
    signature.update(concat(key.hashed, ...signed));
    return signature.finish();
  };
  const user = text(owner);
  const certificate = concat(
    // May certify and sign files.
    certify(0x1f, [issuer(key), created(time), subpacket(CRITICAL | 27, [3])]),
    packet(USER_ID, user),
    certify(0x13, [issuer(key), created(time)], [0xb4], number(user.length, 4), user),
  );

  const [salt, nonce] = [random(16), random(15)];
  const locking = await lockingKey(passphrase, salt, PASSES, LANES, MEMORY);
  const locked = ocb(locking).encrypt(nonce, concat([0xc0 | SECRET_KEY], body), concat(ed448Secret, seed));
  const conditions = concat([AES_256, OCB, 20, ARGON2], salt, [PASSES, LANES, MEMORY], nonce);
  return {
    privateKey: armor('PRIVATE KEY', concat(
      packet(SECRET_KEY, body, [LOCKED, conditions.length], conditions, locked), certificate)),
    publicKey: armor('PUBLIC KEY', concat(packet(PUBLIC_KEY, body), certificate)),
    fingerprint: group(key.fingerprint),
  };
}

/** Reads a private key of the kind this page and the other Dead Drop apps create. It stays locked. */
export function readSigningKey(armored) {
  const [block] = armored.match(/-----BEGIN PGP PRIVATE KEY BLOCK-----[^]*?-----END PGP PRIVATE KEY BLOCK-----/) ?? [];
  if (!block) throw new Error('This is not an OpenPGP private key');
  const all = packets(dearmor(block));
  const reader = new Reader(all[0]?.body ?? []);
  const start = all[0]?.tag === SECRET_KEY ? reader.bytes(10) : [];
  if (start[0] !== 6 || start[5] !== MLDSA87_ED448 || new Reader(start.subarray(6)).number(4) !== PUBLIC_SIZE) {
    throw new Error('This page can only use signing keys made by Dead Drop Encrypt. For other keys, use its Java or Android app');
  }
  const body = concat(start, reader.bytes(PUBLIC_SIZE));
  const key = readKey(body);
  if (reader.number(1) !== LOCKED) throw new Error('This private key is not locked with a passphrase in the expected way');
  const conditions = new Reader(reader.bytes(reader.number(1)));
  if (!same(conditions.bytes(4), [AES_256, OCB, 20, ARGON2])) {
    throw new Error('This private key is not locked with a passphrase in the expected way');
  }
  const salt = conditions.bytes(16);
  const [passes, lanes, memory] = conditions.bytes(3);
  if (memory > MAX_MEMORY) throw new Error('Unlocking this private key needs more memory than a browser has');
  const nonce = conditions.bytes(15);
  conditions.end();
  const locked = reader.bytes(ED448_KEY + SEED + 16);
  reader.end();
  if (all.some(({ tag, body: b }) => tag === SIGNATURE && b[1] === 0x20)) {
    throw new Error('This key has been revoked by its owner');
  }
  const user = all.find(({ tag }) => tag === USER_ID)?.body ?? new Uint8Array(0);

  /** Resolves to a signer for `encrypt`. */
  async function unlock(passphrase) {
    const locking = await lockingKey(passphrase, salt, passes, lanes, memory);
    const clear = ocb(locking).decrypt(nonce, concat([0xc0 | SECRET_KEY], body), locked);
    if (!clear) throw new Error('The passphrase is wrong, or the private key is damaged');
    const secret = expand(clear.slice(0, ED448_KEY), clear.slice(ED448_KEY));
    if (!same(secret.material, key.material)) throw new Error('The private key is damaged');
    return {
      /** Names the recipient, so the recipient cannot pass the file on as if sent by this signer. */
      start: (recipient) => begin(key, secret, 0,
        [created(now()), issuer(key), subpacket(35, [recipient.version], recipient.fingerprint)]),
    };
  }
  /** The part that others may have. Built only from what is known to be public. */
  function publicKey() {
    const rest = all.slice(1);
    if (rest.some(({ tag }) => tag !== SIGNATURE && tag !== USER_ID)) {
      throw new Error('The public key could not be separated from the private one');
    }
    return armor('PUBLIC KEY', concat(packet(PUBLIC_KEY, body), ...rest.map(({ tag, body: b }) => packet(tag, b))));
  }
  return { name: new TextDecoder().decode(user), fingerprint: group(key.fingerprint), unlock, publicKey };
}
