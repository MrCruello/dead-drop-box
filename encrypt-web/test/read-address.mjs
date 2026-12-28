// Prints the drop box address of each key in a file, for the Java tests.
import { readFileSync } from 'node:fs';
import { readKeys } from '../src/keys.js';

for (const key of readKeys(readFileSync(process.argv[2], 'utf8'))) console.log(key.address);
