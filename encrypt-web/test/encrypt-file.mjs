// Usage: node encrypt-file.mjs KEYFILE FILE OUT [URL-ENCODED-NAME]. Only for tests against other OpenPGP programs.
import { createReadStream, createWriteStream, readFileSync, statSync } from 'node:fs';
import { basename } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { encrypt } from '../src/encrypt.js';
import { readKeys } from '../src/keys.js';

const [keyFile, file, out, name] = process.argv.slice(2);
const key = readKeys(readFileSync(keyFile, 'utf8'))[0];
await pipeline(encrypt(key, decodeURIComponent(name ?? basename(file)), statSync(file).size, createReadStream(file)), createWriteStream(out));
console.log(key.description, key.fingerprint);
