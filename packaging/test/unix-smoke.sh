#!/bin/bash
# Checks automatic start on a real Linux or macOS, sending with the app that the drop box offers.
# Usage: unix-smoke.sh deaddrop.jar MODE...
set -euo pipefail
jar=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); shift
drop() { java -jar "$jar" "$@"; }
cd "$(mktemp -d)"
drop config port=18080 outputFolder="$PWD/out" > /dev/null
for mode in "$@"; do
  drop autostart "$mode"
  for i in $(seq 120); do curl -sf http://127.0.0.1:18080/keys/all.asc -o keys.asc && break; sleep 1; done
  echo "sent with $mode" > "$mode.txt"
  curl -sf http://127.0.0.1:18080/apps/deaddrop-encrypt.jar -o encrypt.jar
  java -jar encrypt.jar keys.asc "$mode.txt"
  curl -sf -T "$mode.txt.pgp" http://127.0.0.1:18080/upload/
  cmp "$mode.txt" "out/$mode.txt"
done
drop autostart off
if curl -s -m 3 http://127.0.0.1:18080/ -o /dev/null; then echo 'FAILED: still running after autostart off'; exit 1; fi
echo "ok: $*"
