// The dialog that shows a delivery: warning, progress, login and the answer.
import { ACCEPTED, deliver, isExposed, LOGIN } from './send.js';

const $ = (id) => document.getElementById(id);
let current;
let stopper;

function show(state, message) {
  const running = state === 'sending';
  $('delivery-status').textContent = message;
  $('delivery-progress').hidden = !running;
  $('login').hidden = state !== LOGIN;
  $('delivery-go').hidden = running || state === ACCEPTED;
  $('delivery-go').textContent = state === 'ready' || state === LOGIN ? 'Send' : 'Try again';
  $('delivery-close').textContent = running ? 'Stop' : 'Close';
  $('delivery').dataset.state = state;
}

async function run(login) {
  const mine = new AbortController();
  stopper = mine;
  $('delivery-progress').removeAttribute('value');
  show('sending', 'Sending… Keep this page open.');
  const answer = await deliver(current.address, current.what, login, (part) => {
    if (part < 1) $('delivery-progress').value = part;
    else {
      $('delivery-progress').removeAttribute('value');
      $('delivery-status').textContent = 'Sent. Waiting for the answer of the drop box…';
    }
  }, mine.signal);
  stopper = undefined;
  show(answer.status, answer.message);
  if (answer.status === LOGIN) $(login ? 'login-password' : 'login-username').focus();
  else $('delivery-close').focus();
}

/** @param what see `deliver` */
export function open(title, address, what) {
  current = { address, what };
  $('delivery-title').textContent = title;
  $('delivery-address').textContent = address;
  $('delivery-exposed').hidden = !isExposed(address);
  $('login-username').value = '';
  $('login-password').value = '';
  $('delivery').showModal();
  if (isExposed(address)) show('ready', '');
  else run();
}

function go() {
  if ($('login').hidden) {
    run();
    return;
  }
  const login = { username: $('login-username').value, password: $('login-password').value };
  $('login-password').value = '';
  run(login);
}

function close() {
  if (stopper) stopper.abort();
  else $('delivery').close();
}

export function start() {
  $('delivery-go').addEventListener('click', go);
  $('delivery-close').addEventListener('click', close);
  $('login-password').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') go();
  });
  // The Escape key.
  $('delivery').addEventListener('cancel', (e) => {
    e.preventDefault();
    close();
  });
}
