import { encrypt } from './encrypt.js';
import { readKeys } from './keys.js';

const $ = (id) => document.getElementById(id);
const MAX_KEY = 1024 * 1024;
/** Finished parts are handed to the browser in blocks of this size, so it can keep them outside memory. */
const BLOCK = 16 * 1024 * 1024;
const READ = 1024 * 1024;

let keys = [];
let busy = false;
let typing;
let saved;

function refresh() {
  $('encrypt').disabled = busy || !keys.length || !$('file').files.length;
}

function showKeys(found, problem = '') {
  keys = found;
  $('choice').replaceChildren(...keys.map((key, i) => new Option(key.description, i)));
  $('key-details').hidden = !keys.length;
  $('key-problem').textContent = problem;
  showFingerprint();
  refresh();
}

function showFingerprint() {
  $('fingerprint').textContent = keys[$('choice').value]?.fingerprint ?? '';
}

function readKeyText() {
  clearTimeout(typing);
  const text = $('key').value;
  try {
    showKeys(text.trim() ? readKeys(text) : []);
  } catch (e) {
    showKeys([], e.message);
  }
}

$('key').addEventListener('input', () => {
  // The old key must not be used while the new text is being typed.
  showKeys([]);
  clearResult();
  clearTimeout(typing);
  typing = setTimeout(readKeyText, 300);
});
$('key-file').addEventListener('change', async () => {
  const [file] = $('key-file').files;
  if (!file) return;
  clearResult();
  if (file.size > MAX_KEY) {
    showKeys([], 'This file is too large to be a public key');
    return;
  }
  try {
    $('key').value = await file.text();
    readKeyText();
  } catch (e) {
    showKeys([], `The key file cannot be read: ${e.message}`);
  }
});
$('choice').addEventListener('change', () => {
  showFingerprint();
  clearResult();
});
$('file').addEventListener('change', () => {
  clearResult();
  refresh();
});

function clearResult() {
  if (busy) return;
  if (saved) URL.revokeObjectURL(saved);
  saved = undefined;
  $('done').hidden = true;
  $('status').textContent = '';
  $('problem').textContent = '';
}

async function* read(file) {
  for (let at = 0; at < file.size; at += READ) {
    $('status').textContent = `Encrypting… ${Math.floor((at / file.size) * 100)}%`;
    yield new Uint8Array(await file.slice(at, at + READ).arrayBuffer());
  }
}

$('encrypt').addEventListener('click', async () => {
  const [file] = $('file').files;
  const key = keys[$('choice').value];
  if (!file || !key || busy) return;
  clearResult();
  busy = true;
  refresh();
  $('status').textContent = 'Encrypting…';
  try {
    const blocks = [];
    let parts = [];
    let size = 0;
    for await (const part of encrypt(key, file.name, file.size, read(file))) {
      parts.push(part);
      size += part.length;
      if (size >= BLOCK) {
        blocks.push(new Blob(parts));
        parts = [];
        size = 0;
      }
    }
    // A generic type keeps browsers from opening the file or changing its extension.
    const message = new Blob([...blocks, ...parts], { type: 'application/octet-stream' });
    saved = URL.createObjectURL(message);
    const link = $('save');
    link.href = saved;
    link.download = `${file.name}.pgp`;
    link.textContent = `Save ${file.name}.pgp`;
    $('done').hidden = false;
    $('status').textContent = `Encrypted with ${key.description}. Save the file, then upload it on the drop box page.`;
  } catch (e) {
    $('status').textContent = '';
    $('problem').textContent = `Not encrypted: ${e.message}`;
  } finally {
    busy = false;
    refresh();
  }
});

// Browsers may restore form contents after a reload.
readKeyText();
