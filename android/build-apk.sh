#!/usr/bin/env bash
# Build BruteCracker APK without Gradle: aapt2 + javac + d8 + zipalign + apksigner.
#
# Requirements: JDK 17 (javac/keytool) and Android SDK platform android-34 +
# build-tools 34.0.0 (ANDROID_HOME or ANDROID_SDK_ROOT must point at the SDK).
# CI (.github/workflows/build-apk.yml) installs both on GitHub runners.
#
# Output: android/dist/brutecracker.apk (debug-signed, installable directly).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
BUILD="$ROOT/.build"
DIST="$ROOT/dist"
MID_SDK=26
TARGET_SDK=34

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ] || [ ! -d "$SDK" ]; then
  echo "error: ANDROID_HOME/ANDROID_SDK_ROOT not set to an Android SDK directory" >&2
  exit 1
fi
for tool in javac keytool python3; do
  command -v "$tool" >/dev/null 2>&1 || { echo "error: $tool not found on PATH" >&2; exit 1; }
done

# Prefer android-34 / build-tools 34.0.0, fall back to newest installed.
if [ -f "$SDK/platforms/android-34/android.jar" ]; then
  ANDROID_JAR="$SDK/platforms/android-34/android.jar"
else
  ANDROID_JAR="$(ls -d "$SDK"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -1)"
fi
if [ -d "$SDK/build-tools/34.0.0" ]; then
  BUILD_TOOLS="$SDK/build-tools/34.0.0"
else
  BUILD_TOOLS="$(ls -d "$SDK"/build-tools/* 2>/dev/null | sort -V | tail -1)"
fi
AAPT2="$BUILD_TOOLS/aapt2"
D8="$BUILD_TOOLS/d8"
ZIPALIGN="$BUILD_TOOLS/zipalign"
APKSIGNER="$BUILD_TOOLS/apksigner"
for f in "$ANDROID_JAR" "$AAPT2" "$D8" "$ZIPALIGN" "$APKSIGNER"; do
  [ -e "$f" ] || { echo "error: missing required SDK file: $f" >&2; exit 1; }
done

echo "== Android SDK: $SDK"
echo "== platform jar: $ANDROID_JAR"
echo "== build-tools: $BUILD_TOOLS"

rm -rf "$BUILD" "$DIST"
mkdir -p "$BUILD/dex" "$BUILD/classes" "$DIST"

echo "== [1/5] compile + link resources"
"$AAPT2" compile --dir "$ROOT/res" -o "$BUILD/res.zip"
"$AAPT2" link -o "$BUILD/app-base.apk" \
  -I "$ANDROID_JAR" \
  --manifest "$ROOT/AndroidManifest.xml" \
  --min-sdk-version "$MID_SDK" \
  --target-sdk-version "$TARGET_SDK" \
  --auto-add-overlay \
  "$BUILD/res.zip"

echo "== [2/5] compile Java sources"
find "$ROOT/src" -name '*.java' | sort > "$BUILD/sources.txt"
javac -source 11 -target 11 -encoding UTF-8 \
  -cp "$ANDROID_JAR" -d "$BUILD/classes" @"$BUILD/sources.txt"

echo "== [3/5] dex + package assets"
jar --create --file "$BUILD/classes.jar" -C "$BUILD/classes" .
"$D8" --lib "$ANDROID_JAR" --output "$BUILD/dex" "$BUILD/classes.jar"
python3 - "$BUILD/app-base.apk" "$BUILD/dex/classes.dex" "$ROOT/assets" "$BUILD/app-unaligned.apk" << 'PYEOF'
import os, sys, zipfile
base, dex, assets_dir, out = sys.argv[1:5]
with zipfile.ZipFile(base) as zin, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
    for item in zin.infolist():
        zout.writestr(item.filename, zin.read(item.filename))
    zout.write(dex, "classes.dex")
    for root, _dirs, files in os.walk(assets_dir):
        for name in files:
            full = os.path.join(root, name)
            arc = os.path.relpath(full, assets_dir)
            zout.write(full, os.path.join("assets", arc))
PYEOF

echo "== [4/5] align + sign (debug key)"
"$ZIPALIGN" -f -p 4 "$BUILD/app-unaligned.apk" "$BUILD/app-aligned.apk"
KEYSTORE="$BUILD/debug.keystore"
if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -keystore "$KEYSTORE" \
    -storepass android -alias androiddebugkey -keypass android \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Android Debug,O=BruteCracker,C=US" >/dev/null
fi
"$APKSIGNER" sign \
  --ks "$KEYSTORE" --ks-pass pass:android --key-pass pass:android \
  --ks-key-alias androiddebugkey \
  --out "$DIST/brutecracker.apk" "$BUILD/app-aligned.apk"

echo "== [5/5] verify"
"$APKSIGNER" verify --print-certs "$DIST/brutecracker.apk" >/dev/null
ls -lh "$DIST/brutecracker.apk"
echo "APK built: $DIST/brutecracker.apk"
echo "Install with: adb install brutecracker.apk  (or copy to a phone and open it)"
