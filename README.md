# Dead drop

A small HTTP drop box for Android, Windows, Linux and macOS. It publishes its OpenPGP public keys on a web page and
accepts only files encrypted to one of them. Accepted files are decrypted into a folder you choose. Everything else is
rejected and erased.

It speaks plain HTTP on purpose and is meant to run **behind a gateway of your choice**, such as nginx, Caddy, a
Cloudflare Tunnel or a Tor onion service.

## The three keys

Each drop box creates its own keys at the first start.

| Key | Format | Signing | Encryption |
|---|---|---|---|
| 1 | OpenPGP v6 | ML-DSA-87+Ed448, SLH-DSA-SHAKE-256s | ML-KEM-1024+X448 |
| 2 | OpenPGP v6 | ML-DSA-65+Ed25519 | ML-KEM-768+X25519 |
| 3 | OpenPGP v4 | Ed25519 | X25519 |

Keys 1 and 2 are post-quantum hybrids following RFC 9580 and RFC 9980. Key 3 is not post-quantum; it exists because
GnuPG 2.4 and other older programs cannot use v6 keys. Senders should use the first key their software supports.

New keys are named after the *Public URL* in Settings, for example `Dead drop box (https://drop.example.org)`, so senders
can tell drop boxes apart. Anyone who has a public key can read that address. Without a public URL the name is just
`Dead drop box`. Changing the URL does not change existing keys: use *Replace keys* for that, but files encrypted to the
old keys can then no longer be received.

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

Senders do not need the whole program. **Dead Drop Encrypt** only encrypts a file for a drop box. It has no server and
never uses the network:

The drop box page offers all four for download, and they are on the Releases page:

- **Any modern browser:** `DeadDropEncrypt.html`. Save the page and open it; it also works offline. Files up to 2 GB.
- **Android 8 or later:** `DeadDropEncrypt.apk`. It asks for no permissions, not even internet access.
- **Windows 10 or 11, 64-bit:** unpack `DeadDropEncrypt-portable.zip`. Java is included.
- **Java 17 or later:** `java -jar deaddrop-encrypt.jar` opens a window; add `key.asc report.pdf` to encrypt directly.

Paste or load the public key, compare the fingerprint with the owner, choose the file, and upload the resulting `.pgp`
file on the drop box page.

The browser page is convenient, but has two limits. Its small OpenPGP encryptor is new and has not been independently
audited, while the other apps use Bouncy Castle. And as with any program, a tampered copy could reveal your files. If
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
gpg --import 3.asc && gpg -r "Dead drop box" -e report.pdf
```

GnuPG 2.4 needs key 3 and cannot read the combined `all.asc`.

## What is accepted

- OpenPGP messages, binary or armored, encrypted to one of the three keys, with integrity protection
- One file per upload, within the size limits in Settings

The first bytes are checked while the upload is still running, so wrong files are refused early. A file appears in your
folder only after the whole message has been decrypted and its integrity verified. Existing files are never overwritten.
Senders' signatures are not checked: the drop box does not know its senders, so **treat received files as untrusted**.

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
packaging/windows/build.sh 1.2.0 encrypt                # needs mingw-w64 and zip on Linux
packaging/windows/build.sh 1.2.0 server                 # also needs nsis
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
