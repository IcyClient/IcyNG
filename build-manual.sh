#!/usr/bin/env bash
# Offline IcyNG APK build with SDK build-tools (Java egress blocked in this VM,
# so Gradle/AGP dependency download cannot run; Gradle project files are kept
# for source delivery and this script is the proven build path here).
set -euo pipefail
TOOLCHAIN="${ICYNG_TOOLCHAIN:-$HOME/workspace/android-toolchain}"
# env.sh is never sourced unverified; set ANDROID_HOME/JAVA_HOME
# explicitly in the environment instead.
: "${ANDROID_HOME:=$TOOLCHAIN/android-sdk}"
export ANDROID_HOME
if [ -z "${ICYNG_KEYSTORE_PASSWORD:-}" ]; then
  echo "error: ICYNG_KEYSTORE_PASSWORD is not set (keystore password via environment only)" >&2
  exit 1
fi
PROJ="$(cd "$(dirname "$0")" && pwd)"
BT="$ANDROID_HOME/build-tools/36.0.0"
JAR="$ANDROID_HOME/platforms/android-36/android.jar"
OUT="$PROJ/build/manual"; rm -rf "$OUT"; mkdir -p "$OUT/classes" "$OUT/dex" "$OUT/aar"
unzip -q -o "$PROJ/app/libs/libv2ray.aar" -d "$OUT/aar"
# Version comes from app/build.gradle only: a hardcoded copy here
# silently shipped v2.20 APKs as versionCode 22 / 2.19.
VERSION_CODE="$(sed -n 's/.*versionCode[[:space:]]*\([0-9]*\).*/\1/p' "$PROJ/app/build.gradle" | head -n1)"
VERSION_NAME="$(sed -n "s/.*versionName[[:space:]]*'\([^']*\)'.*/\1/p" "$PROJ/app/build.gradle" | head -n1)"
[ -n "$VERSION_CODE" ] && [ -n "$VERSION_NAME" ] || { echo "error: version not found in app/build.gradle" >&2; exit 1; }
echo "Version: $VERSION_NAME ($VERSION_CODE)"
"$BT/aapt2" compile --dir "$PROJ/app/src/main/res" -o "$OUT/res.zip"
"$BT/aapt2" link -o "$OUT/unsigned.apk" -I "$JAR" \
  --manifest "$PROJ/app/src/main/AndroidManifest.xml" \
  --min-sdk-version 24 --target-sdk-version 36 \
  --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" \
  --java "$OUT/gen" "$OUT/res.zip"
javac -encoding UTF-8 -source 17 -target 17 -cp "$JAR:$OUT/aar/classes.jar:$PROJ/app/libs/zxing-core.jar" -d "$OUT/classes" \
  $(find "$PROJ/app/src/main/java" "$OUT/gen" -name '*.java')
# dex app classes + libv2ray classes
(cd "$OUT/classes" && zip -q -r "$OUT/app-classes.jar" .)
# Minify/obfuscate with R8 (v2.56; R8 ships inside d8.jar).
# Keep rules protect the JNI surface (go/libv2ray) and manifest
# components; everything else shrinks. Mapping is kept beside
# the build output for crash deobfuscation, never shipped.
java -cp "$BT/lib/d8.jar" com.android.tools.r8.R8 --release \
  --lib "$JAR" --min-api 24 --output "$OUT/dex" \
  --pg-conf "$PROJ/app/proguard-rules.pro" \
  --pg-map-output "$OUT/mapping.txt" \
  "$OUT/app-classes.jar" "$OUT/aar/classes.jar" "$PROJ/app/libs/zxing-core.jar"
cd "$OUT/dex" && zip -9 -q "$OUT/unsigned.apk" classes.dex
# Native executables ship as lib*.so and are extracted on install
# (useLegacyPackaging); deflate-9 keeps the download smaller without
# changing the pinned binaries or installed size.
mkdir -p "$OUT/pkg/assets"
for abi in ${ABIS:-arm64-v8a armeabi-v7a x86_64 x86}; do
  case "$abi" in arm64-v8a|armeabi-v7a|x86_64|x86) ;;
    *) echo "unknown ABI: $abi" >&2; exit 1;; esac
  mkdir -p "$OUT/pkg/lib/$abi"
  cp "$OUT/aar/jni/$abi/libgojni.so" "$OUT/pkg/lib/$abi/"
  # Aether/Psiphon executables ship as lib*.so (no x86 build upstream;
  # Aether reports unavailable on x86, Xray still works there).
  if [ -d "$PROJ/app/src/main/jniLibs/$abi" ]; then
    cp "$PROJ/app/src/main/jniLibs/$abi"/lib*.so "$OUT/pkg/lib/$abi/"
  fi
done
cp "$OUT/aar/assets/geoip.dat" "$OUT/aar/assets/geosite.dat" "$OUT/pkg/assets/"
find "$OUT/pkg" -exec touch -d "@${SOURCE_DATE_EPOCH:-1704067200}" {} +
cd "$OUT/pkg" && zip -9 -q -X -r "$OUT/unsigned.apk" lib && zip -9 -q -X "$OUT/unsigned.apk" assets/geoip.dat assets/geosite.dat
"$BT/zipalign" -f -P 16 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"
KS="${ICYNG_KEYSTORE:-$TOOLCHAIN/debug.keystore}"
APK_BASE="$(basename "${APK_NAME:-IcyNG.apk}")"
case "$APK_BASE" in *.apk) ;; *) echo "APK_NAME must end .apk" >&2; exit 1;; esac
# Password via environment reference, never in argv.
"$BT/apksigner" sign --ks "$KS" --ks-pass env:ICYNG_KEYSTORE_PASSWORD --key-pass env:ICYNG_KEYSTORE_PASSWORD \
  --out "$OUT/$APK_BASE" "$OUT/aligned.apk"
echo "Built: $OUT/$APK_BASE"
