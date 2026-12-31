#!/bin/bash
# Checks automatic start on a real Linux or macOS, sending with the app that the drop box offers.
# Usage: unix-smoke.sh deaddrop.jar MODE...
set -euo pipefail
jar=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); shift
drop() { java -jar "$jar" "$@"; }
cd "$(mktemp -d)"
# The address goes into the keys, so that the sender app can send by itself.
drop config port=18080 publicUrl=http://127.0.0.1:18080 outputFolder="$PWD/out" > /dev/null
for mode in "$@"; do
  drop autostart "$mode"
  for i in $(seq 120); do curl -sf http://127.0.0.1:18080/keys/all.asc -o keys.asc && break; sleep 1; done
  echo "sent with $mode" > "$mode.txt"
  curl -sf http://127.0.0.1:18080/apps/deaddrop-encrypt.jar -o encrypt.jar
  java -jar encrypt.jar --send keys.asc "$mode.txt"
  cmp "$mode.txt" "out/$mode.txt"
done
# Only signed files from approved senders. The running drop box notices the change by itself.
echo 'a long passphrase' | java -jar encrypt.jar --new-key Alice
drop config acceptKeys=true > /dev/null
for i in $(seq 60); do curl -s http://127.0.0.1:18080/ | grep -q 'Submit public key' && break; sleep 1; done
code=$(curl -s -o /dev/null -w '%{http_code}' -T 'Alice private signing key.asc' http://127.0.0.1:18080/key/)
if [ "$code" != 422 ]; then echo "FAILED: private key answered with $code"; exit 1; fi
java -jar encrypt.jar --send-key 'Alice private signing key.asc' keys.asc
if [ "$(ls out/Pending_Public_Key | wc -l)" != 1 ]; then echo 'FAILED: one key should wait'; exit 1; fi
drop senders waiting
drop senders approve "$(ls out/Pending_Public_Key | sed 's/.*_//; s/[.]asc$//')"
if [ -n "$(ls out/Pending_Public_Key)" ]; then echo 'FAILED: the approved key still waits'; exit 1; fi
drop config requireSignature=true > /dev/null
for i in $(seq 60); do curl -s http://127.0.0.1:18080/ | grep -q 'approved senders' && break; sleep 1; done
echo signed > signed.txt
java -jar encrypt.jar keys.asc signed.txt unsigned.pgp
code=$(curl -s -o /dev/null -w '%{http_code}' -T unsigned.pgp http://127.0.0.1:18080/upload/)
if [ "$code" != 422 ]; then echo "FAILED: unsigned file answered with $code"; exit 1; fi
if java -jar encrypt.jar --send keys.asc signed.txt refused.pgp; then echo 'FAILED: a refused file was called accepted'; exit 1; fi
echo 'a long passphrase' | java -jar encrypt.jar --send --sign 'Alice private signing key.asc' keys.asc signed.txt
cmp signed.txt out/Alice/signed.txt

drop config requireSignature=false > /dev/null

# Key 4 comes and goes with its setting, and stays the same key.
curl -sf http://127.0.0.1:18080/keys/4.asc -o 4.asc
if curl -sf http://127.0.0.1:18080/keys/3.asc -o /dev/null; then echo 'FAILED: key 3 is retired'; exit 1; fi
java -jar encrypt.jar 4.asc signed.txt four.pgp
offers() { for i in $(seq 60); do [ "$(curl -s -o "$2" -w '%{http_code}' http://127.0.0.1:18080/keys/4.asc)" = "$1" ] && return; sleep 1; done; echo "FAILED: key 4 is not $1"; exit 1; }
drop config offerP521=false > /dev/null
offers 404 /dev/null
answer=$(curl -s -T four.pgp http://127.0.0.1:18080/upload/)
case $answer in *'encrypted to key 4'*) ;; *) echo "FAILED: file for key 4 answered with $answer"; exit 1;; esac
drop config offerP521=true > /dev/null
offers 200 again.asc
cmp 4.asc again.asc
curl -sf -T four.pgp http://127.0.0.1:18080/upload/
if command -v gpg > /dev/null; then
  export GNUPGHOME=$PWD/gnupg; mkdir -m 700 gnupg
  gpg --batch --quiet --import 4.asc
  echo 'from GnuPG' > gnupg.txt
  gpg --batch --quiet --trust-model always -r 'Dead drop box' -o gnupg.pgp -e gnupg.txt
  curl -sf -T gnupg.pgp http://127.0.0.1:18080/upload/
  cmp gnupg.txt out/gnupg.txt
fi

drop autostart off
if curl -s -m 3 http://127.0.0.1:18080/ -o /dev/null; then echo 'FAILED: still running after autostart off'; exit 1; fi
echo "ok: $*"
