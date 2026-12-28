#!/bin/bash
# Builds the Windows packages on Linux: "encrypt" makes the portable encryption apps, "server" the Dead drop installer
# and portable zip. The server packs the encryption app, so that one comes first.
# Needs: JDK 21 (JAVA_HOME or PATH), nsis, gcc-mingw-w64-x86-64, zip, curl. Build the jar with Gradle first.
set -euo pipefail
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)
version=${1:?usage: build.sh VERSION encrypt|server}
what=${2:?usage: build.sh VERSION encrypt|server}
work=$root/build/windows
out=$root/build/dist
source ./jdk.properties
jlink=${JAVA_HOME:+$JAVA_HOME/bin/}jlink

mkdir -p "$work" "$out"
zip=${WINDOWS_JDK_ZIP:-$work/windows-jdk.zip}
[ -f "$zip" ] || curl -fsSL -o "$zip" "$JDK_URL"
echo "$JDK_SHA256  $zip" | sha256sum -c -

rm -rf "$work/jdk" "$work/runtime" "$work/DeadDrop" "$work/DeadDropEncrypt" "$work/DeadDropEncrypt-offline"
mkdir -p "$work/jdk"
unzip -q "$zip" '*/jmods/*' -d "$work/jdk"
"$jlink" --module-path "$(echo "$work"/jdk/*/jmods)" --strip-debug --no-header-files --no-man-pages --compress zip-6 \
  --add-modules java.base,java.desktop,java.logging,java.management,java.naming,java.sql,java.xml,jdk.unsupported,jdk.charsets,jdk.crypto.ec,jdk.crypto.mscapi \
  --output "$work/runtime"

cc=x86_64-w64-mingw32-gcc
echo '1 ICON "icon.ico"' > "$work/icon.rc"
x86_64-w64-mingw32-windres -I . "$work/icon.rc" -O coff -o "$work/icon.o"
flags=(-municode -Os -s -Wall -Wextra -Werror launcher.c "$work/icon.o")

# stage NAME CLI JAR TITLE README
stage() {
  local dir=$work/$1
  mkdir -p "$dir/lib"
  cp -r "$work/runtime" "$dir/runtime"
  cp "$3" "$dir/lib/"
  local names=("-DJAR=L\"$(basename "$3")\"" "-DTITLE=L\"$4\"")
  $cc "${flags[@]}" "${names[@]}" -mwindows -o "$dir/$1.exe"
  $cc "${flags[@]}" "${names[@]}" -DCONSOLE -mconsole -o "$dir/$2.exe"
  sed 's/$/\r/' "$5" > "$dir/README.txt"
  (cat "$root/LICENSE"; echo; cat "$root/THIRD-PARTY.txt") > "$dir/LICENSES.txt"
  rm -f "$out/$1-portable.zip"
  (cd "$work" && zip -qr9 "$out/$1-portable.zip" "$1")
}
case $what in
encrypt)
  stage DeadDropEncrypt deaddrop-encrypt-cli "$root/encrypt-desktop/build/app/deaddrop-encrypt.jar" "Dead Drop Encrypt" README-encrypt.txt
  stage DeadDropEncrypt-offline deaddrop-encrypt-offline-cli "$root/encrypt-desktop/build/app/deaddrop-encrypt-offline.jar" \
    "Dead Drop Encrypt" README-encrypt-offline.txt
  ;;
server)
  stage DeadDrop deaddrop-cli "$root/desktop/build/app/deaddrop.jar" "Dead drop" README.txt
  makensis -V2 -NOCD "-DVERSION=$version" "-DAPPDIR=$work/DeadDrop" "-DOUTFILE=$out/DeadDrop-Setup.exe" installer.nsi
  ;;
*)
  echo "unknown: $what" >&2; exit 1
  ;;
esac
ls -l "$out"
