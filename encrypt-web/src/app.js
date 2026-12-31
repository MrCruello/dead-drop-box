import { open, start } from './delivery.js';
import { encrypt } from './encrypt.js';
import { readKeys } from './keys.js';
import { createKey, readSigningKey } from './sign.js';

const $ = (id) => document.getElementById(id);
const MAX_KEY = 1024 * 1024;
/** Finished parts are handed to the browser in blocks of this size, so it can keep them outside memory. */
const BLOCK = 16 * 1024 * 1024;
const READ = 1024 * 1024;

let keys = [];
let busy = false;
let typing;
let saved;
/** The locked private key, when the file is to be signed. */
let signingKey;
/** The encrypted file and the address in its key. */
let sendable;

/* global SENDING -- set by the build, which leaves out everything after `SENDING &&` in the offline copy. */
const addressNow = () => keys[$('choice').value]?.address;

function showSendButtons() {
  for (const [id, address, label] of [['send', sendable?.address, 'Send to'], ['send-key', signingKey && addressNow(), 'Send my public key to'],
    ['send-new-key', signingKey && addressNow(), 'Send my public key to']]) {
    $(id).hidden = !address;
    $(id).textContent = `${label} ${address}`;
  }
}

function sendKey() {
  try {
    open('Send my public key', addressNow(), { body: signingKey.publicKey(), name: `${signingKey.name || 'key'} public key.asc`, fingerprint: signingKey.fingerprint });
  } catch (e) {
    $('sign-problem').textContent = e.message;
  }
}
if (SENDING) {
  start();
  $('send').addEventListener('click', () => open('Send the encrypted file', sendable.address, { body: sendable.message }));
  $('send-key').addEventListener('click', sendKey);
  $('send-new-key').addEventListener('click', sendKey);
}

function refresh() {
  $('encrypt').disabled = busy || !keys.length || !$('file').files.length || Boolean($('sign-problem').textContent);
  $('encrypt').textContent = signingKey ? 'Sign and encrypt' : 'Encrypt';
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
  $('key-warning').textContent = keys[$('choice').value]?.warning ?? '';
  if (SENDING) showSendButtons();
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
  sendable = undefined;
  $('done').hidden = true;
  $('status').textContent = '';
  $('problem').textContent = '';
}

function showSigningKey(key, problem = '') {
  signingKey = key;
  $('sign-details').hidden = !key;
  $('sign-owner').textContent = key ? `Signs as ${key.name}, key ${key.fingerprint}` : '';
  $('sign-problem').textContent = problem;
  $('passphrase').value = '';
  clearResult();
  if (SENDING) showSendButtons();
  refresh();
}

$('sign-file').addEventListener('change', async () => {
  const [file] = $('sign-file').files;
  showSigningKey();
  if (!file) return;
  try {
    if (file.size > MAX_KEY) throw new Error('This file is too large to be a private key');
    const key = readSigningKey(await file.text());
    if ($('sign-file').files[0] === file) showSigningKey(key);
  } catch (e) {
    showSigningKey(undefined, e.message);
  }
});
$('sign-off').addEventListener('click', () => {
  $('sign-file').value = '';
  showSigningKey();
  $('sign-file').focus();
});
$('passphrase').addEventListener('input', clearResult);

function offer(link, name, content) {
  if (link.href) URL.revokeObjectURL(link.href);
  link.href = URL.createObjectURL(new Blob([content], { type: 'application/octet-stream' }));
  link.download = name;
  link.textContent = `Save ${name}`;
}

$('create-key').addEventListener('click', async () => {
  const [name, passphrase] = [$('new-name').value.trim(), $('new-passphrase').value];
  $('created').hidden = true;
  $('create-problem').textContent = '';
  if (passphrase !== $('new-repeat').value) {
    $('create-problem').textContent = 'The passphrases are different';
    return;
  }
  $('create-key').disabled = true;
  $('create-status').textContent = 'Creating the key…';
  try {
    const created = await createKey(name, passphrase);
    const base = name.replace(/[/\\:*?"<>|]/g, '_');
    offer($('save-private'), `${base} private signing key.asc`, created.privateKey);
    offer($('save-public'), `${base} public key.asc`, created.publicKey);
    $('new-fingerprint').textContent = created.fingerprint;
    $('created').hidden = false;
    $('create-status').textContent = 'Your key is ready.';
    $('new-passphrase').value = '';
    $('new-repeat').value = '';
    if (!busy) {
      $('sign-file').value = '';
      showSigningKey(readSigningKey(created.privateKey));
    }
  } catch (e) {
    $('create-status').textContent = '';
    $('create-problem').textContent = `No key created: ${e.message}`;
  } finally {
    $('create-key').disabled = false;
  }
});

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
  $('status').textContent = signingKey ? 'Unlocking your signing key…' : 'Encrypting…';
  const signedBy = signingKey;
  try {
    const signer = await signedBy?.unlock($('passphrase').value);
    const blocks = [];
    let parts = [];
    let size = 0;
    for await (const part of encrypt(key, file.name, file.size, read(file), signer)) {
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
    if (SENDING && key.address) sendable = { message, address: key.address };
    if (SENDING) showSendButtons();
    $('done').hidden = false;
    $('status').textContent = `Encrypted with ${key.description}, ${signedBy ? `signed by ${signedBy.name}` : 'not signed'}. ${sendable ? 'Save it, or send it now.' : 'Save the file, then upload it on the drop box page.'}`;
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
