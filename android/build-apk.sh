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
MID_SDK=21  # Android 5.0+ (WebView file chooser + Material theme need API 21)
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
# Preserve each aapt2 entry's compression type exactly. resources.arsc MUST
# stay STORED (uncompressed) or Android rejects the package at install time.
with zipfile.ZipFile(base) as zin, zipfile.ZipFile(out, "w") as zout:
    for item in zin.infolist():
        with zin.open(item) as fh:
            data = fh.read()
        zi = zipfile.ZipInfo(item.filename, date_time=item.date_time)
        zi.compress_type = zipfile.ZIP_STORED if item.filename == "resources.arsc" else item.compress_type
        zi.external_attr = item.external_attr
        zout.writestr(zi, data)
    with open(dex, "rb") as fh:
        dex_data = fh.read()
    dzi = zipfile.ZipInfo("classes.dex")
    dzi.compress_type = zipfile.ZIP_DEFLATED
    zout.writestr(dzi, dex_data)
    for root, _dirs, files in os.walk(assets_dir):
        for name in sorted(files):
            full = os.path.join(root, name)
            arc = os.path.relpath(full, assets_dir)
            azi = zipfile.ZipInfo(os.path.join("assets", arc))
            azi.compress_type = zipfile.ZIP_DEFLATED
            with open(full, "rb") as fh:
                zout.writestr(azi, fh.read())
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
  --v1-signing-enabled true --v2-signing-enabled true \
  --v3-signing-enabled true --v4-signing-enabled false \
  --out "$DIST/brutecracker.apk" "$BUILD/app-aligned.apk"

echo "== [5/5] verify"
"$APKSIGNER" verify --verbose --print-certs "$DIST/brutecracker.apk" | grep -E "Verified|scheme|Number of signers" || true
"$AAPT2" dump badging "$DIST/brutecracker.apk" > "$BUILD/badging.txt"
head -n 3 "$BUILD/badging.txt"
grep -q "^package:" "$BUILD/badging.txt" || { echo "error: aapt2 badging has no package line - APK does not parse"; exit 1; }
python3 - "$DIST/brutecracker.apk" << 'PYEOF'
import sys, zipfile
apk = sys.argv[1]
with zipfile.ZipFile(apk) as z:
    info = {i.filename: i for i in z.infolist()}
    assert "AndroidManifest.xml" in info, "missing AndroidManifest.xml"
    assert "classes.dex" in info, "missing classes.dex"
    assert "resources.arsc" in info, "missing resources.arsc"
    assert info["resources.arsc"].compress_type == zipfile.ZIP_STORED, \
        "resources.arsc must be STORED (uncompressed) or Android rejects the APK"
    assert "assets/www/index.html" in info, "missing assets/www/index.html"
print("APK structure OK: manifest, dex, assets present; resources.arsc stored uncompressed")
PYEOF
ls -lh "$DIST/brutecracker.apk"
echo "APK built: $DIST/brutecracker.apk"
echo "Install with: adb install brutecracker.apk  (or copy to a phone and open it)"
