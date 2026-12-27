#!/bin/bash
# Builds the Windows installer and portable zip on Linux.
# Needs: JDK 21 (JAVA_HOME or PATH), nsis, gcc-mingw-w64-x86-64, zip, curl. Run "./gradlew :desktop:appJar" first.
set -euo pipefail
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)
version=${1:?usage: build.sh VERSION}
jar=$root/desktop/build/app/deaddrop.jar
work=$root/build/windows
out=$root/build/dist
source ./jdk.properties
jlink=${JAVA_HOME:+$JAVA_HOME/bin/}jlink

mkdir -p "$work" "$out"
zip=${WINDOWS_JDK_ZIP:-$work/windows-jdk.zip}
[ -f "$zip" ] || curl -fsSL -o "$zip" "$JDK_URL"
echo "$JDK_SHA256  $zip" | sha256sum -c -

rm -rf "$work/jdk" "$work/DeadDrop"
mkdir -p "$work/jdk" "$work/DeadDrop/lib"
unzip -q "$zip" '*/jmods/*' -d "$work/jdk"
"$jlink" --module-path "$(echo "$work"/jdk/*/jmods)" --strip-debug --no-header-files --no-man-pages --compress zip-6 \
  --add-modules java.base,java.desktop,java.logging,java.management,java.naming,java.sql,java.xml,jdk.unsupported,jdk.charsets,jdk.crypto.mscapi \
  --output "$work/DeadDrop/runtime"
cp "$jar" "$work/DeadDrop/lib/"

cc=x86_64-w64-mingw32-gcc
echo '1 ICON "icon.ico"' > "$work/icon.rc"
x86_64-w64-mingw32-windres -I . "$work/icon.rc" -O coff -o "$work/icon.o"
flags=(-municode -Os -s -Wall -Wextra -Werror launcher.c "$work/icon.o")
$cc "${flags[@]}" -mwindows -o "$work/DeadDrop/DeadDrop.exe"
$cc "${flags[@]}" -DCONSOLE -mconsole -o "$work/DeadDrop/deaddrop-cli.exe"
sed 's/$/\r/' README.txt > "$work/DeadDrop/README.txt"
(cat "$root/LICENSE"; echo; cat "$root/THIRD-PARTY.txt") > "$work/DeadDrop/LICENSES.txt"

rm -f "$out/DeadDrop-portable.zip"
(cd "$work" && zip -qr9 "$out/DeadDrop-portable.zip" DeadDrop)
makensis -V2 -NOCD "-DVERSION=$version" "-DAPPDIR=$work/DeadDrop" "-DOUTFILE=$out/DeadDrop-Setup.exe" installer.nsi
ls -l "$out"
