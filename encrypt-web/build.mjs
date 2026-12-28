// Bundles everything into one HTML file, twice: build/DeadDropEncrypt.html can send, DeadDropEncrypt-offline.html cannot.
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { build } from 'esbuild';

process.chdir(import.meta.dirname);
const hash = (content) => `sha256-${createHash('sha256').update(content).digest('base64')}`;
const escape = (s) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');

const [, version] = readFileSync('../build.gradle', 'utf8').match(/version = '([0-9.]+)'/);
const noble = ['ciphers', 'curves', 'hashes', 'post-quantum']
  .map((name) => `@noble/${name}\n\n${readFileSync(`node_modules/@noble/${name}/LICENSE`, 'utf8')}`);
const licenses = [`Dead Drop Encrypt\n\n${readFileSync('../LICENSE', 'utf8')}`, ...noble].join('\n\n');
const style = readFileSync('src/page.css', 'utf8');
mkdirSync('build', { recursive: true });

for (const sending of [true, false]) {
  const bundle = await build({
    entryPoints: ['src/app.js'], bundle: true, minify: true, write: false, format: 'iife', charset: 'ascii',
    target: ['chrome111', 'firefox115', 'safari16.4'], legalComments: 'none', define: { SENDING: String(sending) }, logLevel: 'warning',
  });
  const script = bundle.outputFiles[0].text;
  if (/<\/script|<!--/i.test(script)) throw new Error('The script cannot be embedded in HTML');
  if (/XMLHttpRequest|fetch\(/.test(script) !== sending) throw new Error('Only one of the two pages may contain code for sending');

  const values = {
    SCRIPT_HASH: hash(script), STYLE_HASH: hash(style), STYLE: style, SCRIPT: script, VERSION: version,
    // Without this permission the browser itself blocks every connection.
    CONNECT: sending ? 'connect-src http: https:; ' : '',
    LICENSES: escape(licenses),
  };
  const page = readFileSync('src/page.html', 'utf8')
    .replace(sending ? /<!--offline-->[^]*?<!--\/offline-->/g : /<!--sending-->[^]*?<!--\/sending-->/g, '')
    .replace(/<!--\/?(sending|offline)-->/g, '')
    .replace(/\{\{(\w+)\}\}/g, (_, name) => values[name]);
  const file = `build/DeadDropEncrypt${sending ? '' : '-offline'}.html`;
  writeFileSync(file, page);
  console.log(`${file}, ${page.length} bytes`);
}
