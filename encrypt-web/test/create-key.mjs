// Usage: node create-key.mjs NAME PRIVATE-KEY-FILE PUBLIC-KEY-FILE < PASSPHRASE. Only for tests against other OpenPGP programs.
import { readFileSync, writeFileSync } from 'node:fs';
import { createKey } from '../src/sign.js';

const [name, privateFile, publicFile] = process.argv.slice(2);
const key = await createKey(decodeURIComponent(name), readFileSync(0, 'utf8'));
writeFileSync(privateFile, key.privateKey);
writeFileSync(publicFile, key.publicKey);
