# Dead drop

A small HTTP drop box for Android, Windows, Linux and macOS. It publishes its OpenPGP public keys on a web page and
accepts only files encrypted to one of them and, if you want, only those signed by senders you approved. Accepted files are decrypted into a folder you choose. Everything else is
rejected and erased.

It speaks plain HTTP on purpose and is meant to run **behind a gateway of your choice**, such as nginx, Caddy, a
Cloudflare Tunnel or a Tor onion service.

## The keys

Each drop box creates its own three keys at the first start.

| Key | Format | Signing | Encryption |
|---|---|---|---|
| 1 | OpenPGP v6 | ML-DSA-87+Ed448, SLH-DSA-SHAKE-256s | ML-KEM-1024+X448 |
| 2 | OpenPGP v6 | ML-DSA-65+Ed25519 | ML-KEM-768+X25519 |
| 4 | OpenPGP v4 | ECDSA P-521 | ECDH P-521 |

Keys 1 and 2 are post-quantum hybrids following RFC 9580 and RFC 9980. Key 4 is not post-quantum; it exists because
GnuPG 2.4 and other older programs cannot use v6 keys. Senders should use the first key their software supports.

If nobody needs key 4, switch off *Offer the P-521 key for GnuPG* in Settings, or use
`java -jar deaddrop.jar config offerP521=false`. Files for it are then refused. Switching it on again brings back the same key.

**Key 3 is retired.** Up to version 1.5.0 there was a key 3 with Curve25519. Since 1.6.0 it is no longer created, published or
accepted, and files for it are refused with an explanation. Senders who used it need key 4. Its file stays on your device,
unused, until you press *Replace keys*.

New keys are named after the *Public URL* in Settings, for example `Dead drop box (https://drop.example.org)`, so senders
can tell drop boxes apart. Anyone who has a public key can read that address. Without a public URL the name is just
`Dead drop box`. Changing the URL does not change existing keys: use *Replace keys* for that, but files encrypted to the
old keys can then no longer be received.

### Which algorithms, and why

On 30 December 2026 the NSA, CISA, NIST and others published a
[joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography): elliptic
curves other than P-384 and P-521 should be replaced quickly by NIST's post-quantum standards.
[NIST's timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) say when each one ends:

| Algorithm | NIST | Used here |
|---|---|---|
| ML-KEM, ML-DSA, SLH-DSA, AES-256 | acceptable | keys 1 and 2, new signing keys |
| P-384, P-521, RSA | acceptable through 2028, deprecated from 2029, disallowed from 2033 | key 4, and senders' own keys |
| P-256, Ed25519 and other curves under 384 bits | deprecated now, disallowed after 2027 | only for senders approved earlier |

- Keys 1 and 2 also contain a curve (X448, Ed448, X25519, Ed25519). NIST's timeline allows an older curve beside ML-KEM. An
  attacker has to break both parts.
- NIST does not name X25519. It is treated like Ed25519 here, because it is a curve of the same size.
- **Key 4 does not protect against someone who records a file today and decrypts it with a quantum computer later.** Use key 1
  or 2 for anything that must stay secret for long.
- Key 4 uses the older OpenPGP v4 format, because GnuPG 2.4 cannot read v6. That format uses SHA-1 for the key's fingerprint and
  to detect changes inside the encryption, but not for signatures. NIST ends SHA-1 after 2030.
- "Acceptable" is about the algorithms. These programs are **not** FIPS 140 validated, and no authority has approved them.

## Install

Downloads are on the Releases page.

- **Android 8 or later:** `DeadDrop.apk`. Choose a folder in Settings, then press Start. Allow running in the
  background, or Android cuts the connection when the phone is idle. While the server runs it keeps the processor
  awake, which uses battery. Start at boot takes effect after the first unlock.
- **Windows 10 or 11, 64-bit:** `DeadDrop-Setup.exe`, or unpack `DeadDrop-portable.zip`. Java is included. The files
  have no Windows signature, so SmartScreen warns.
- **Linux, macOS:** `deaddrop.jar` with Java 17 or later: `java -jar deaddrop.jar`. Without a display, use the
  commands: `java -jar deaddrop.jar help`.

Check a download with `sha256sum -c SHA256SUMS`. When the repository is public, releases also carry a GitHub
attestation: `gh attestation verify FILE --repo OWNER/REPO`.

### Automatic start

| System | At login | At boot, before login |
|---|---|---|
| Windows | registry `Run` entry | scheduled task; asks for administrator approval; cannot save to network drives |
| Linux (systemd) | user service | user service with lingering |
| macOS | LaunchAgent | not available |
| Android | | after the first unlock |

macOS is not tested yet, and neither are real Android devices. Windows and Linux are tested on every push.

After updating the Windows version, a drop box that starts at boot stays stopped until you press Start or restart.

## Behind a gateway

The server listens on `127.0.0.1:8080` by default. If the gateway is on another device, set the listen address to
`0.0.0.0` and add the gateway's address to *Trusted gateways*, so login throttling sees the real visitors. The gateway
**must** provide HTTPS or Tor: with plain HTTP, anyone on the path can read the password, or replace the published keys
with their own. Senders should compare fingerprints with you through another channel in any case.

Files are protected by their own encryption, but the login and submitted public keys only by the gateway. To protect those
against later quantum computers too, let the gateway offer the TLS 1.3 key exchange `X25519MLKEM768` or
`SecP384r1MLKEM1024`, with an RSA or P-384 certificate. For nginx with OpenSSL 3.5 or later that is
`ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:secp384r1;`. Current browsers support the first one. The Java and Android
apps use the TLS of their system, which may not be post-quantum.

nginx, under a path (set *Path prefix* to `/drop`):

```nginx
location /drop {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_request_buffering off;
    client_max_body_size 600m;
}
```

Caddy:

```
drop.example.org {
    reverse_proxy 127.0.0.1:8080
}
```

Tor (`torrc`):

```
HiddenServiceDir /var/lib/tor/drop
HiddenServicePort 80 127.0.0.1:8080
```

## Sending a file

Senders do not need the whole program. **Dead Drop Encrypt** only encrypts a file for a drop box, signs it if needed, and
sends it if you want. The drop box page offers these four for download, and they are on the Releases page:

- **Any modern browser:** `DeadDropEncrypt.html`. Save the page and open it; it also works offline. Files up to 2 GB.
- **Android 8 or later:** `DeadDropEncrypt.apk`. It asks for no permission except internet access.
- **Windows 10 or 11, 64-bit:** unpack `DeadDropEncrypt-portable.zip`. Java is included.
- **Java 17 or later:** `java -jar deaddrop-encrypt.jar` opens a window; add `key.asc report.pdf` to encrypt directly.

Paste or load the public key, compare the fingerprint with the owner, choose the file, and encrypt it. Then press *Send*, or
upload the resulting `.pgp` file on the drop box page.

### Sending from the app

The *Send* buttons appear when the drop box's key contains its address, so the owner must have set a *Public URL* before
the keys were created. An app connects only when you press *Send*, and only to the address shown on the button. It tells
you whether the drop box accepted the file or refused it, and why. *Send my public key* sends the public part of your
signing key, for owners who accept that.

```
java -jar deaddrop-encrypt.jar --send key.asc report.pdf
java -jar deaddrop-encrypt.jar --send-key "Alice private signing key.asc" key.asc
```

- If the drop box asks for a login, the app asks you and never saves it. Scripts can set `DEADDROP_LOGIN=USERNAME:PASSWORD`.
- For `.onion` addresses, start Tor, Tor Browser or Orbot on the same device. Open the browser page in Tor Browser instead.
- An `http://` address without Tor lets others on the way read the login, and swap a public key. The app warns you.
- The browser page can only send to drop boxes from version 1.5.0 on. The other apps also work with 1.4.0.
- So that a saved copy of that page can read the answer, the drop box lets any web page send to `/upload` and `/key` and read
  the answer. Such pages get no access to your files or keys, and browsers never add a stored login for them.

### Copies that cannot send

Each app also exists as an offline copy on the Releases page, for those who want to be sure that nothing leaves the device:
`DeadDropEncrypt-offline.html`, `.apk`, `-portable.zip` and `deaddrop-encrypt-offline.jar`. Android gives that app no
internet permission, browsers block every connection of that page, and the Windows and Java copies do not contain the code
for sending. The Android app can be installed next to the other one.

### Which one to trust

The browser page is convenient, but has two limits. Its small OpenPGP code is new and has not been independently
audited, while the other apps use Bouncy Castle. And as with any program, a tampered copy could reveal your files or your signing
key. If
the drop box has neither HTTPS nor Tor, get the apps from the Releases page, or compare their SHA-256 with `SHA256SUMS`
there. A checksum shown by the drop box itself proves nothing if someone can change the page.

The owner can switch the downloads off in Settings (*Offer the encryption apps to senders*), or with
`java -jar deaddrop.jar config offerApps=false`. They are on by default and need the login if there is one.

The full program can do the same with *Encrypt a file*, or:

```
java -jar deaddrop.jar encrypt key.asc report.pdf
curl -T report.pdf.pgp https://drop.example.org/upload/
```

With other OpenPGP programs:

```
rsop encrypt 1.asc < report.pdf > report.pdf.pgp
gpg --import 4.asc && gpg -r "Dead drop box" -e report.pdf
```

Copies of `DeadDropEncrypt.html` saved before 1.6.0 can use keys 1 and 2, but not key 4.

GnuPG 2.4 needs key 4 and cannot read the combined `all.asc`. If `gpg` still knows an older key of this drop box, name the new
one by its fingerprint: `gpg -r FINGERPRINT -e report.pdf`.

## Only signed files from approved senders

By default anyone who can reach the page can send files. You can instead accept only files that are encrypted **and**
signed by someone on your list. Unsigned files, and files signed by anyone else, are then rejected and erased.

**Senders, once:** in Dead Drop Encrypt, choose *Create a signing key*, enter a name and a passphrase, and save the two
files. Give the *public key* file to the owner, or submit it on the page if the owner allows that. Keep the *private signing key* file and its passphrase: without them you
need a new key, and the owner has to approve it.

**Owner, once per sender:** open *Approved senders* and add the public key. Compare the fingerprint with the sender
through another channel. Then switch on *Accept only signed files from approved senders* in Settings.

**Senders, for every file:** load the private signing key, enter the passphrase, and encrypt.

The log names the sender of every file, and each sender's files go into a folder with the name you gave them. The page
tells visitors that a signature is needed, but never who is approved. Changes to the list apply to the next upload.

The same with commands:

```
java -jar deaddrop-encrypt.jar --new-key Alice                                            # sender, once
java -jar deaddrop.jar senders add "Alice public key.asc" Alice                           # owner, once
java -jar deaddrop.jar config requireSignature=true                                       # owner, once
java -jar deaddrop-encrypt.jar --sign "Alice private signing key.asc" key.asc report.pdf  # sender, every file
```

New keys use ML-DSA-87+Ed448, which is post-quantum. Existing OpenPGP keys can be approved too, with SHA-2 or SHA-3:

| Sender's key | New | Approved before 1.6.0 |
|---|---|---|
| ML-DSA, SLH-DSA | yes | works |
| RSA from 3072 bits, ECDSA P-384 and P-521, Ed448 | yes | works |
| RSA from 2048 to 3071 bits | no | works, with a warning |
| Ed25519, ECDSA P-256 and other curves | no | works with a warning until 31 December 2027 (UTC), then refused |

If the main key of a sender is weaker than the key that signs, the main key counts. An approved key can still be renewed,
for example after its owner extended it. The Android, Windows and Java apps can also sign with such
keys; the browser page only with keys made by Dead Drop Encrypt. With other programs:

```
gpg -r "Dead drop box" -u alice@example.org --sign --encrypt report.pdf
rsop encrypt --sign-with alice-private.asc 1.asc < report.pdf > report.pdf.pgp
```

### Letting visitors submit their public key

Switch on *Accept public keys from visitors* in Settings to add a form for that to the page. It is off by default. The
key is sent as it is, neither encrypted nor signed. The drop box accepts only one OpenPGP public key per file, and only
one that you could approve; private keys and everything else are rejected and erased.

A key arrives as `Pending_Public_Key/NAME_FINGERPRINT.asc` in your folder for received files. The file contains nothing
but the key. It then waits under *Approved senders*: compare the fingerprint with the sender through another channel, then
press *Approve*. Nothing is ever approved by itself.

```
curl -T "Alice public key.asc" https://drop.example.org/key/     # visitor
java -jar deaddrop.jar config acceptKeys=true                    # owner, once
java -jar deaddrop.jar senders waiting                           # list the submitted keys
java -jar deaddrop.jar senders approve FINGERPRINT Alice         # or: senders reject FINGERPRINT
```

- Anyone who can reach the page can submit a key under any name. Only the fingerprint tells whose it is.
- Without HTTPS or Tor on the gateway, someone on the way could replace the key with their own.
- A key can have at most 1 MB, and at most 100 keys can wait at a time.
- After you choose another folder for received files, keys waiting in the old one are no longer listed.

### What a signature does not do


- It covers the content, not the file name.
- Someone who intercepts an encrypted upload can send the same upload again, and it arrives twice. HTTPS or Tor on the
  gateway prevents the interception.
- It says who signed a file, not that the file is harmless.
- Files encrypted with other programs may not name the drop box they were signed for. Whoever receives such a file could
  pass it on to you with the original signature. Dead Drop Encrypt always names the drop box, which rules this out.

## What is accepted

- OpenPGP messages, binary or armored, encrypted to one of the keys on the page, with integrity protection
- One file per upload, within the size limits in Settings
- If you switched that on: only with a valid signature from an approved sender

The first bytes are checked while the upload is still running, so wrong files are refused early. A file appears in your
folder only after the whole message has been decrypted and its integrity, and the signature if required, verified.
Existing files are never overwritten. Unless you accept only approved senders, signatures are ignored and anyone may have
sent a file, so **treat received files as untrusted**.

"Erased" means deleted. Flash storage can keep old blocks, and no program can rule that out.

## Where secrets live

- **Desktop:** private keys are in files only your account can read, so the server can start unattended. Anyone who
  controls your account can read them. `%LOCALAPPDATA%\DeadDrop`, `~/.local/share/deaddrop` or
  `~/Library/Application Support/DeadDrop`.
- **Android:** private keys are encrypted with a key held by the Android Keystore and excluded from backups.
- The password is stored as an Argon2id hash.

There is no key backup: if the device is lost, files encrypted to it but not yet received cannot be opened.

## Building

Needs JDK 21, plus the Android SDK (`ANDROID_HOME`) for the Android apps and Node.js 22 for the web page.

```
(cd encrypt-web && npm ci && npm test && npm run build) # encrypt-web/build/DeadDropEncrypt.html
./gradlew test appJar assembleDebug                     # the jars are in desktop/build/app and encrypt-desktop/build/app
packaging/windows/build.sh 1.6.0 encrypt                # needs mingw-w64 and zip on Linux
packaging/windows/build.sh 1.6.0 server                 # also needs nsis
```

A drop box built this way offers no encryption apps. To pack them in, put the four files under their release names into
one folder and add `-PsenderApps=FOLDER`.

Set `RSOP` to an `rsop` 0.14 binary to include the interoperability tests with it. After `npm ci`, the Java
tests also decrypt what the web page's code encrypts.

### Releasing

Set the version in `build.gradle`, then press Actions → Build → Run workflow on `main`, or push the matching tag
`vX.Y.Z`. This builds, tests on Windows and Linux, signs the
APKs and publishes the release. It needs these repository secrets: `ANDROID_KEYSTORE_BASE64`,
`ANDROID_KEYSTORE_PASSWORD` and `ANDROID_KEY_ALIAS`.

## License

Dead drop is under the [MIT License](LICENSE). The bundled libraries keep their own licenses, listed in
[THIRD-PARTY.txt](THIRD-PARTY.txt).
