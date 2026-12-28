// Sends a file or a public key to a drop box, and judges its answer. The offline copy of the page is built without this.
const MAX_SHOWN = 400;

export const ACCEPTED = 'accepted';
export const LOGIN = 'login';
export const REFUSED = 'not accepted';
export const UNKNOWN = 'not confirmed';

const answer = (status, message) => ({ status, message });

/** True when others on the way can read and change what is sent. */
export function isExposed(address) {
  const { protocol, hostname } = new URL(address);
  return protocol === 'http:' && !hostname.endsWith('.onion') && !['localhost', '127.0.0.1', '[::1]'].includes(hostname);
}

/** The text comes from a stranger: one short line without anything that could change how it is displayed. */
function printable(text) {
  const clean = text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\s]+/gu, ' ').trim();
  return clean.length <= MAX_SHOWN ? clean : `${clean.slice(0, MAX_SHOWN)}…`;
}

/** @param fingerprint of the public key that was sent, or undefined for a file */
export function judge(status, text, fingerprint, login) {
  const said = printable(text);
  if (status === 200) {
    if (!said.startsWith('Received:')) {
      return answer(UNKNOWN, 'Not confirmed: the answer does not come from a drop box. A Wi-Fi login page may be in between, or the address has changed.');
    }
    if (!fingerprint) return answer(ACCEPTED, 'The drop box accepted the file.');
    return said.replaceAll(' ', '').includes(fingerprint.replaceAll(' ', ''))
      ? answer(ACCEPTED, `The drop box received your public key. The owner still has to approve it, and will compare this fingerprint with you: ${fingerprint}`)
      : answer(UNKNOWN, `The drop box confirmed a different key than yours. Someone may have replaced it on the way. Tell the owner your fingerprint: ${fingerprint}`);
  }
  if (status === 401) return answer(LOGIN, login ? 'The username or password is wrong.' : 'This drop box asks for a username and password.');
  const says = said && ` It says: ${said}`;
  const reason = status === 404
    ? fingerprint ? 'This drop box does not take public keys. Give yours to the owner in another way.' : 'There is no drop box at this address.'
    : status === 413 ? `The file is too large for this drop box.${says}`
      : status === 429 ? 'Too many login attempts. Wait a minute and try again.'
        : `The server refused with code ${status}.${says}`;
  return answer(REFUSED, `Not accepted. ${reason}`);
}

function put(url, body, headers, progress, signal) {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    let allSent = false;
    request.open('PUT', url);
    for (const [name, value] of Object.entries(headers)) request.setRequestHeader(name, value);
    request.upload.onprogress = (e) => progress(e.loaded / e.total);
    request.upload.onload = () => { allSent = true; };
    request.onload = () => (request.responseURL === url ? resolve(request) : reject(Object.assign(new Error('moved'), { allSent })));
    request.onerror = () => reject(Object.assign(new Error('failed'), { allSent }));
    request.onabort = () => reject(Object.assign(new Error('stopped'), { allSent }));
    signal.addEventListener('abort', () => request.abort());
    if (signal.aborted) request.abort();
    else request.send(body);
  });
}

/**
 * @param what `{ body, name, fingerprint }`; a file has no name, because the real one travels inside the encryption only
 * @param login `{ username, password }` or undefined
 */
export async function deliver(address, { body, name = 'message.pgp', fingerprint }, login, progress, signal) {
  const url = new URL(`${address}/${fingerprint ? 'key' : 'upload'}/`).href;
  const headers = {};
  if (login) {
    const bytes = new TextEncoder().encode(`${login.username}:${login.password}`);
    headers.Authorization = `Basic ${btoa(String.fromCharCode(...bytes))}`;
  }
  let probe;
  try {
    // Tells whether a login is needed, before a large file is on its way.
    probe = await fetch(url, { method: 'HEAD', headers, signal, redirect: 'error', credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' });
  } catch {
    return answer(REFUSED, signal.aborted ? 'Not sent. You stopped it.'
      : 'Not sent. This page cannot reach the drop box. It may be switched off, need Tor Browser, or be older than version 1.5. '
        + 'Save the file, and upload it on the drop box page.');
  }
  if (probe.status !== 405) return judge(probe.status, '', fingerprint, login);
  try {
    const { status, responseText } = await put(url + encodeURIComponent(name), body,
      { ...headers, 'Content-Type': 'application/octet-stream' }, progress, signal);
    return judge(status, responseText, fingerprint, login);
  } catch ({ message, allSent }) {
    const reason = message === 'stopped' ? 'You stopped it.'
      : message === 'moved' ? 'The server points to another address.' : 'The connection failed, or something in between refused it.';
    return allSent
      ? answer(UNKNOWN, `Everything was sent, but no readable answer came back. ${reason} Ask the owner whether it arrived, or send it again.`)
      : answer(REFUSED, `Not sent. ${reason}`);
  }
}
