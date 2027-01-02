#!/usr/bin/env bash
# Offline IcyNG APK build with SDK build-tools. Gradle project
# files are kept for source delivery; this script is the manual
# build path and must use the same pinned toolchain as Gradle.
set -euo pipefail
TOOLCHAIN="${ICYNG_TOOLCHAIN:-$HOME/android-toolchain}"
# env.sh is never sourced unverified; set ANDROID_HOME/JAVA_HOME
# explicitly in the environment instead.
: "${ANDROID_HOME:=$TOOLCHAIN/android-sdk}"
export ANDROID_HOME
if [ -z "${ICYNG_KEYSTORE_PASSWORD:-}" ]; then
  echo "error: ICYNG_KEYSTORE_PASSWORD is not set (keystore password via environment only)" >&2
  exit 1
fi
PROJ="$(cd "$(dirname "$0")" && pwd)"
# compileSdk 37.1 / targetSdk 37 / minSdk 29 (app/build.gradle).
# Manual and Gradle builds must stamp identical SDK metadata,
# so the default build-tools matches the Gradle lane (37.0.0)
# and a missing/old toolchain fails closed before any output.
BT="${BT:-$ANDROID_HOME/build-tools/37.0.0}"
JAR="${JAR:-$ANDROID_HOME/platforms/android-37.1/android.jar}"
[ -x "$BT/aapt2" ] || { echo "error: aapt2 not found in $BT (need build-tools 37.0.0)" >&2; exit 1; }
[ -f "$JAR" ] || { echo "error: android.jar not found: $JAR (need platform android-37.1)" >&2; exit 1; }
# aapt2 37.0.0 prints "2.20-<build>" to stderr, not the
# build-tools revision; the exact revision lives in
# source.properties and must match exactly (no substring match).
if ! grep -qx "Pkg.Revision=37.0.0" "$BT/source.properties" 2>/dev/null; then
  echo "error: build-tools must be exactly 37.0.0 (Pkg.Revision in $BT/source.properties)" >&2
  exit 1
fi
PLATFORM_DIR="$(dirname "$JAR")"
PLATFORM_API="$(sed -n 's/^AndroidVersion\.ApiLevel=//p' "$PLATFORM_DIR/source.properties" 2>/dev/null | head -n1)"
case "$PLATFORM_DIR" in
  */android-37.1) { [ "$PLATFORM_API" = "37" ] || [ "$PLATFORM_API" = "37.1" ]; } \
    || { echo "error: platform android-37.1 source.properties ApiLevel must be 37 (found '${PLATFORM_API:-unknown}')" >&2; exit 1; } ;;
  *) echo "error: JAR must be platforms/android-37.1/android.jar" >&2; exit 1 ;;
esac

# --- Pinned toolchain (must match Gradle: AGP 9.5.3, Kotlin
# 2.5.0, JDK 17). No silent fallback to an older kotlinc, the
# build-tools d8.jar R8, or a debug keystore. ---
EXPECTED_KOTLIN_VERSION="2.5.0"
EXPECTED_KOTLIN_COMPILER_SHA256="44a42f73196008f43d58e64b66899bf5eec932108d21b7c09f78064991c44348"
EXPECTED_KOTLIN_STDLIB_SHA256="6163cdd7e635d01bf9f0329f9b4e7f67bb46454497c235e82d129fee470183a7"
EXPECTED_R8_VERSION="9.5.29"
EXPECTED_R8_SHA256="f8c762ff84640b10083b934a47278758a7665977e618fab0c927fff00521dea3"
EXPECTED_JAVA_MAJOR="17"
sha256_file() { sha256sum "$1" | awk '{print $1}'; }
require_sha256() { # file expected label
  local actual
  [ -s "$1" ] || { echo "error: missing/empty $3: $1" >&2; exit 1; }
  actual="$(sha256_file "$1")"
  [ "$actual" = "$2" ] || {
    echo "error: $3 SHA-256 $actual != pinned $2" >&2; exit 1; }
}

# Signer gate: a release-named/manual APK must never fall back
# to a debug keystore. The expected certificate SHA-256 must be
# supplied explicitly (reviewed value / secure environment);
# it is verified after signing below. The observed vc33000
# certificate is not hard-coded here because its relation to
# the installed phone build is not yet proven.
[ -n "${ICYNG_KEYSTORE:-}" ] \
  || { echo "error: ICYNG_KEYSTORE is not set; refusing debug-keystore fallback" >&2; exit 1; }
KS="$ICYNG_KEYSTORE"
EXPECTED_SIGNER_SHA256="$(printf '%s' "${ICYNG_EXPECTED_SIGNER_SHA256:-}" | tr -d ':[:space:]' | tr 'A-F' 'a-f')"
[[ "$EXPECTED_SIGNER_SHA256" =~ ^[0-9a-f]{64}$ ]] \
  || { echo "error: ICYNG_EXPECTED_SIGNER_SHA256 must be the expected certificate SHA-256 (64 hex chars)" >&2; exit 1; }

# --- Fail-closed preflight (before touching any previous output) ---
# Every ABI shipped must carry its full native set; a missing,
# empty, wrong-architecture, or unexpected .so aborts the build.
# There is no environment variable or flag that skips this, the
# 16KB gate below, or any required library.
#   arm64-v8a/armeabi-v7a/x86_64: libaether+libpsiphon
#     +libhysteria1+libicybindshim (jniLibs) and libgojni (libv2ray.aar)
#   x86: libgojni+libhev only -- Aether/Psiphon have no x86 build
#     upstream (documented exception; those engines report
#     unavailable on x86) and sing-box was removed in vc32700.
#     Any .so in jniLibs/x86 (incl. a stale libsingbox.so) is
#     an unexpected, unverified binary and also aborts.
ABIS_LIST="${ABIS:-arm64-v8a armeabi-v7a x86_64 x86}"
ABI_COUNT=0
for abi in $ABIS_LIST; do
  case "$abi" in arm64-v8a|armeabi-v7a|x86_64|x86) ;;
    *) echo "error: unknown ABI: $abi" >&2; exit 1;; esac
  ABI_COUNT=$((ABI_COUNT + 1))
  seen=0
  for other in $ABIS_LIST; do [ "$other" = "$abi" ] && seen=$((seen + 1)); done
  [ "$seen" -eq 1 ] || { echo "error: duplicate ABI: $abi" >&2; exit 1; }
done
[ "$ABI_COUNT" -ge 1 ] || { echo "error: ABIS is empty" >&2; exit 1; }
APK_BASE="$(basename "${APK_NAME:-IcyNG.apk}")"
case "$APK_BASE" in *.apk) ;; *) echo "error: APK_NAME must end .apk" >&2; exit 1;; esac
# Non-universal build must carry the ABI in its name (v2.79): a
# plain name is read as universal by the updater.
if [ "$ABI_COUNT" -ne 4 ]; then
  case "$APK_BASE" in *"${ABIS_LIST%% *}"*) ;; *)
    echo "error: APK_NAME must contain the ABI (${ABIS_LIST%% *})" >&2; exit 1;; esac
fi
# Shipped Psiphon entries gate, before any packaging.
python3 "$PROJ/tools/check-psiphon-entries.py" || {
  echo "error: psiphon server entries gate failed" >&2; exit 1; }
# The manual path must generate the same BuildConfig field the
# Gradle path generates, from the independent provenance pin
# only (never derived from the asset at build time).
ENTRIES_PIN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("sha256") or "")' "$PROJ/tools/psiphon-entries.provenance.json")"
[[ "$ENTRIES_PIN" =~ ^[0-9a-f]{64}$ ]] || {
  echo "error: psiphon-server-entries-hash-mismatch" >&2; exit 1; }
required_libs() { # abi -> required jniLibs .so names, space separated
  case "$1" in
    x86) echo "" ;;
    *) echo "libaether.so libpsiphon.so libhysteria1.so libicybindshim.so" ;;
  esac
}
optional_libs() { # abi -> optional jniLibs .so names (none)
  case "$1" in
    x86) echo "" ;;
    *) echo "" ;;
  esac
}
elf_ok() { # file abi: ELF magic + class + e_machine for the ABI
  local file="$1" abi="$2" bytes class machine
  bytes="$(od -An -v -tu1 -N20 "$file" 2>/dev/null)" || return 1
  # shellcheck disable=SC2086
  set -- $bytes
  [ "$#" -ge 20 ] || return 1
  [ "$1" = 127 ] && [ "$2" = 69 ] && [ "$3" = 76 ] && [ "$4" = 70 ] || return 1
  class="$5"; machine=$(( ${19} + ${20} * 256 ))
  case "$abi" in
    arm64-v8a)   [ "$class" = 2 ] && [ "$machine" = 183 ] ;;
    armeabi-v7a) [ "$class" = 1 ] && [ "$machine" = 40 ] ;;
    x86_64)      [ "$class" = 2 ] && [ "$machine" = 62 ] ;;
    x86)         [ "$class" = 1 ] && [ "$machine" = 3 ] ;;
    *) return 1 ;;
  esac
}
# Hash pins: identical to fetch-cores.sh / app/build.gradle /
# NOTICES.md. Manual preflight verifies the same pins Gradle
# verifies; presence/ELF alone is not enough.
declare -A ARCHIVE_SHA256=(
  [libv2ray.aar]="0fe8b1443d95279971128b66e5973e4e1dc88e3a7f68bcd896006d9afe9d7309"
  [hev-socks5-tunnel.aar]="1bbdf035cf1185bcff63a3c8396b4949cff8cf385023d3f4d16dff786902ad34"
  [zxing-core.jar]="79f35eddfe9d72b3a0c84324a712d6fd4c14263e34cff15cb2ab1f3fad6e5392"
)
declare -A JNI_SHA256=(
  [arm64-v8a/libaether.so]="116ba398d5fd83fd95732293a233ba5a5c25753620f1678ccbd096501cef72a1"
  [armeabi-v7a/libaether.so]="5848b79c6a691f088cd09989031ea5dce1108ab35f40ac6085d7ecbfe32530a6"
  [x86_64/libaether.so]="a58d55fbb3d0bf518783bc8705b14095a6596aeee13cecb14db17b0061bef6b0"
  [arm64-v8a/libpsiphon.so]="8363b11afdc909cbf82c128412c6d01a07cc84ca70a0f9f9eb50154de72b41f0"
  [armeabi-v7a/libpsiphon.so]="1108ad78addc895aaa822d933b341c32f26bc1c0cc0f767d2f09ae80337dfcb1"
  [x86_64/libpsiphon.so]="c81ccd01a68f17441e5d64ece82c9e9d30b2e3c23998ed941d6784d89a091bf9"
  [arm64-v8a/libhysteria1.so]="ec3e1e20b965f6307f1ca15f878655f93685208b6885553480332c5139cb5217"
  [armeabi-v7a/libhysteria1.so]="f3e40f67abcbc23f12f065d80519466e6f0a1281327a96b587a89ae207cd0493"
  [x86_64/libhysteria1.so]="6d39ea1b2357610c3e961d8aa535c8258d418b8bdd308f6c71383f0cafaba403"
  [arm64-v8a/libicybindshim.so]="945e8b1b721671dd94d7257dab6bc20812d6360987e71a883635567743618ef4"
  [armeabi-v7a/libicybindshim.so]="f9b39122a68adeee6718180c235f40594c46bc350bd7e8d77f917381f16308c5"
  [x86_64/libicybindshim.so]="16ca9bc6a7da54fc7635ac63de114515cf79349e88f901494a31d71dbdab92a8"
)
require_jni_pin() { # abi lib file
  local pin="${JNI_SHA256[$1/$2]:-}"
  [[ "$pin" =~ ^[0-9a-f]{64}$ ]] || {
    echo "error: no SHA-256 pin for $1/$2; present binary fails closed" >&2; exit 1; }
  require_sha256 "$3" "$pin" "$1/$2"
}
for tool in aapt2 zipalign apksigner; do
  [ -x "$BT/$tool" ] || { echo "error: missing build tool $BT/$tool" >&2; exit 1; }
done
[ -f "$JAR" ] || { echo "error: missing $JAR" >&2; exit 1; }
[ -f "$KS" ] || { echo "error: keystore not found: $KS" >&2; exit 1; }
AAR="$PROJ/app/libs/libv2ray.aar"
[ -s "$AAR" ] || { echo "error: missing/empty $AAR (run fetch-cores.sh)" >&2; exit 1; }
[ -s "$PROJ/app/libs/zxing-core.jar" ] || { echo "error: missing/empty app/libs/zxing-core.jar (run fetch-cores.sh)" >&2; exit 1; }
HEV_AAR="$PROJ/app/libs/hev-socks5-tunnel.aar"
[ -s "$HEV_AAR" ] || { echo "error: missing/empty $HEV_AAR (run fetch-cores.sh)" >&2; exit 1; }
require_sha256 "$AAR" "${ARCHIVE_SHA256[libv2ray.aar]}" "app/libs/libv2ray.aar"
require_sha256 "$HEV_AAR" "${ARCHIVE_SHA256[hev-socks5-tunnel.aar]}" "app/libs/hev-socks5-tunnel.aar"
require_sha256 "$PROJ/app/libs/zxing-core.jar" "${ARCHIVE_SHA256[zxing-core.jar]}" "app/libs/zxing-core.jar"
HEV_LIST="$(unzip -Z1 "$HEV_AAR")" || { echo "error: cannot list $HEV_AAR" >&2; exit 1; }
grep -Fxq "classes.jar" <<<"$HEV_LIST" || { echo "error: $HEV_AAR lacks classes.jar" >&2; exit 1; }
for abi in $ABIS_LIST; do
  grep -Fxq "jni/$abi/libhev-socks5-tunnel.so" <<<"$HEV_LIST" \
    || { echo "error: $HEV_AAR lacks jni/$abi/libhev-socks5-tunnel.so" >&2; exit 1; }
done
AAR_LIST="$(unzip -Z1 "$AAR")" || { echo "error: cannot list $AAR" >&2; exit 1; }
for entry in classes.jar assets/geoip.dat assets/geosite.dat; do
  grep -Fxq "$entry" <<<"$AAR_LIST" || { echo "error: $AAR lacks $entry" >&2; exit 1; }
  entry_size="$(unzip -p "$AAR" "$entry" | wc -c)"
  [ "$entry_size" -gt 0 ] || { echo "error: $AAR entry $entry is empty" >&2; exit 1; }
done
for abi in $ABIS_LIST; do
  grep -Fxq "jni/$abi/libgojni.so" <<<"$AAR_LIST" \
    || { echo "error: $AAR lacks jni/$abi/libgojni.so" >&2; exit 1; }
  for lib in $(required_libs "$abi"); do
    f="$PROJ/app/src/main/jniLibs/$abi/$lib"
    [ -s "$f" ] || { echo "error: missing/empty native library $f (run fetch-cores.sh)" >&2; exit 1; }
    elf_ok "$f" "$abi" \
      || { echo "error: $f is not an ELF for $abi" >&2; exit 1; }
    require_jni_pin "$abi" "$lib" "$f"
  done
  for lib in $(optional_libs "$abi"); do
    f="$PROJ/app/src/main/jniLibs/$abi/$lib"
    if [ -e "$f" ]; then
      [ -s "$f" ] || { echo "error: empty optional native library $f" >&2; exit 1; }
      elf_ok "$f" "$abi" \
        || { echo "error: $f is not an ELF for $abi" >&2; exit 1; }
      require_jni_pin "$abi" "$lib" "$f"
    else
      echo "note: optional $lib absent for $abi"
    fi
  done
  for f in "$PROJ/app/src/main/jniLibs/$abi"/*.so; do
    [ -e "$f" ] || continue
    case " $(required_libs "$abi") $(optional_libs "$abi") " in
      *" $(basename "$f") "*) ;;
      *) echo "error: unexpected native library $f" >&2; exit 1 ;;
    esac
  done
done
# 16KB page-size gate for exactly the ABIs being shipped. A
# below-16KB is reported OPEN loudly and blocks release builds
# (ICYNG_RELEASE=1); internal builds continue so the defect can be
# tested, never claimed release-ready. Missing/wrong-arch libs
# already failed closed above.
command -v python3 >/dev/null 2>&1 \
  || { echo "error: python3 required for tools/check-native.py" >&2; exit 1; }
# shellcheck disable=SC2086
if ! python3 "$PROJ/tools/check-native.py" $ABIS_LIST; then
  echo "WARNING: 16KB native gate OPEN for ABIs: $ABIS_LIST (libpsiphon below 16KB upstream; sing-box removed in vc32700); internal build only, NOT release-ready" >&2
  if [ "${ICYNG_RELEASE:-}" = "1" ]; then
    echo "error: release build blocked by 16KB gate" >&2; exit 1
  fi
  # Fail closed by default (v3.01): continuing past an open 16KB
  # gate requires an explicit internal-build declaration, so a
  # release-named build can never slip through by omission.
  if [ "${ICYNG_INTERNAL:-}" != "1" ]; then
    echo "error: 16KB gate OPEN; set ICYNG_INTERNAL=1 for an internal build (never release)" >&2; exit 1
  fi
fi

OUT="$PROJ/build/manual"; rm -rf "$OUT"; mkdir -p "$OUT/classes" "$OUT/dex" "$OUT/aar" "$OUT/hev-aar"
unzip -q -o "$AAR" -d "$OUT/aar"
unzip -q -o "$HEV_AAR" -d "$OUT/hev-aar"
# Version comes from app/build.gradle only: a hardcoded copy here
# silently shipped v2.20 APKs as versionCode 22 / 2.19.
VERSION_CODE="$(sed -n 's/.*versionCode[[:space:]]*\([0-9]*\).*/\1/p' "$PROJ/app/build.gradle" | head -n1)"
VERSION_NAME="$(sed -n "s/.*versionName[[:space:]]*'\([^']*\)'.*/\1/p" "$PROJ/app/build.gradle" | head -n1)"
[ -n "$VERSION_CODE" ] && [ -n "$VERSION_NAME" ] || { echo "error: version not found in app/build.gradle" >&2; exit 1; }
echo "Version: $VERSION_NAME ($VERSION_CODE)"
"$BT/aapt2" compile --dir "$PROJ/app/src/main/res" -o "$OUT/res.zip"
"$BT/aapt2" link -o "$OUT/unsigned.apk" -I "$JAR" \
  --manifest "$PROJ/app/src/main/AndroidManifest.xml" \
  --compile-sdk-version-code 37 \
  --min-sdk-version 29 --target-sdk-version 37 \
  --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" \
  --java "$OUT/gen" "$OUT/res.zip"
# Kotlin app sources. kotlinc/stdlib/R8/JDK are pinned exactly;
# PATH and fixed legacy toolchain locations are never searched
# silently. Set KOTLINC, KOTLIN_STDLIB, ICYNG_R8_JAR and
# JAVA_HOME explicitly, or place the pinned artifacts under
# $ICYNG_TOOLCHAIN/kotlin-2.5.0, $ICYNG_TOOLCHAIN/r8 and
# $ICYNG_TOOLCHAIN/jdk.
export JAVA_HOME="${JAVA_HOME:-$TOOLCHAIN/jdk}"
[ -x "$JAVA_HOME/bin/java" ] || { echo "error: java not found under JAVA_HOME" >&2; exit 1; }
JAVA_VERSION_OUTPUT="$("$JAVA_HOME/bin/java" -version 2>&1 | head -n1)"
JAVA_MAJOR="$(printf '%s\n' "$JAVA_VERSION_OUTPUT" | sed -n 's/.*version "\([0-9][0-9]*\).*/\1/p')"
[ "$JAVA_MAJOR" = "$EXPECTED_JAVA_MAJOR" ] \
  || { echo "error: JDK must be $EXPECTED_JAVA_MAJOR (found: $JAVA_VERSION_OUTPUT)" >&2; exit 1; }
KOTLINC_BIN="${KOTLINC:-$TOOLCHAIN/kotlin-2.5.0/kotlinc/bin/kotlinc}"
[ -x "$KOTLINC_BIN" ] || { echo "error: pinned kotlinc not found (set KOTLINC to Kotlin $EXPECTED_KOTLIN_VERSION)" >&2; exit 1; }
KOTLIN_HOME="$(dirname "$(dirname "$KOTLINC_BIN")")"
KOTLIN_COMPILER_JAR="$KOTLIN_HOME/lib/kotlin-compiler.jar"
KOTLIN_STDLIB_JAR="${KOTLIN_STDLIB:-$KOTLIN_HOME/lib/kotlin-stdlib.jar}"
require_sha256 "$KOTLIN_COMPILER_JAR" "$EXPECTED_KOTLIN_COMPILER_SHA256" "kotlin-compiler.jar"
require_sha256 "$KOTLIN_STDLIB_JAR" "$EXPECTED_KOTLIN_STDLIB_SHA256" "kotlin-stdlib.jar"
KOTLINC_VERSION_OUTPUT="$(JAVA_HOME="$JAVA_HOME" PATH="$JAVA_HOME/bin:$PATH" "$KOTLINC_BIN" -version 2>&1 | head -n1)"
case "$KOTLINC_VERSION_OUTPUT" in
  *"kotlinc-jvm $EXPECTED_KOTLIN_VERSION "*) ;;
  *) echo "error: kotlinc must be $EXPECTED_KOTLIN_VERSION (found: $KOTLINC_VERSION_OUTPUT)" >&2; exit 1 ;;
esac
R8_JAR="${ICYNG_R8_JAR:-$TOOLCHAIN/r8/r8lib-$EXPECTED_R8_VERSION.jar}"
require_sha256 "$R8_JAR" "$EXPECTED_R8_SHA256" "R8 $EXPECTED_R8_VERSION jar"
R8_VERSION_OUTPUT="$("$JAVA_HOME/bin/java" -cp "$R8_JAR" com.android.tools.r8.R8 --version 2>&1 | head -n1)"
case "$R8_VERSION_OUTPUT" in
  "R8 $EXPECTED_R8_VERSION "*) ;;
  *) echo "error: R8 must be $EXPECTED_R8_VERSION (found: $R8_VERSION_OUTPUT)" >&2; exit 1 ;;
esac
echo "Toolchain: $JAVA_VERSION_OUTPUT; $KOTLINC_VERSION_OUTPUT; $R8_VERSION_OUTPUT; build-tools 37.0.0"
mkdir -p "$OUT/gen/com/ali/icyng"
cat > "$OUT/gen/com/ali/icyng/BuildConfig.java" <<EOF
package com.ali.icyng;

public final class BuildConfig {
    public static final String PINNED_PSIPHON_ENTRIES_SHA256 =
        "$ENTRIES_PIN";

    private BuildConfig() {
    }
}
EOF
"$KOTLINC_BIN" -jvm-target 17 -cp "$JAR:$OUT/aar/classes.jar:$PROJ/app/libs/zxing-core.jar" \
  -d "$OUT/classes" \
  $(find "$PROJ/app/src/main/java" -name '*.kt') \
  "$OUT/gen/com/ali/icyng/R.java" \
  "$OUT/gen/com/ali/icyng/BuildConfig.java"
# dex app classes + libv2ray classes
(cd "$OUT/classes" && zip -q -r "$OUT/app-classes.jar" .)
# Minify/obfuscate with pinned R8 $EXPECTED_R8_VERSION (the
# same R8 AGP 9.5.3 embeds; never the build-tools d8.jar).
# Keep rules protect the JNI surface (go/libv2ray) and manifest
# components; everything else shrinks. Mapping is kept beside
# the build output for crash deobfuscation, never shipped.
# Any unsupported/malformed Kotlin metadata diagnostic is a
# build error, not a warning to ship through.
R8_LOG="$OUT/r8.log"
set +e
"$JAVA_HOME/bin/java" -cp "$R8_JAR" com.android.tools.r8.R8 --release \
  --lib "$JAR" --min-api 29 --output "$OUT/dex" \
  --pg-conf "$PROJ/app/proguard-rules.pro" \
  --pg-map-output "$OUT/mapping.txt" \
  "$OUT/app-classes.jar" "$OUT/aar/classes.jar" "$OUT/hev-aar/classes.jar" "$PROJ/app/libs/zxing-core.jar" "$KOTLIN_STDLIB_JAR" \
  >"$R8_LOG" 2>&1
R8_EXIT=$?
set -e
cat "$R8_LOG"
[ "$R8_EXIT" -eq 0 ] || { echo "error: R8 failed with exit $R8_EXIT" >&2; exit 1; }
if grep -Eiq 'kotlin.*metadata|metadata.*kotlin|malformed.*metadata|unsupported.*metadata' "$R8_LOG"; then
  echo "error: R8 reported Kotlin metadata incompatibility; refusing to ship" >&2
  exit 1
fi
# Package EVERY dex R8 emitted: shipping only classes.dex drops
# classes2.dex+ classes and crashes at launch (multidex).
DEX_FILES="$(cd "$OUT/dex" && ls classes*.dex 2>/dev/null || true)"
[ -n "$DEX_FILES" ] || { echo "error: R8 emitted no dex" >&2; exit 1; }
find "$OUT/dex" -name 'classes*.dex' -exec touch -d "@${SOURCE_DATE_EPOCH:-1704067200}" {} +
cd "$OUT/dex" && zip -9 -q -X "$OUT/unsigned.apk" $DEX_FILES
# Native executables ship as lib*.so and are extracted on install
# (useLegacyPackaging); deflate-9 keeps the download smaller without
# changing the pinned binaries or installed size.
mkdir -p "$OUT/pkg/assets"
for abi in $ABIS_LIST; do
  mkdir -p "$OUT/pkg/lib/$abi"
  cp "$OUT/aar/jni/$abi/libgojni.so" "$OUT/pkg/lib/$abi/"
  cp "$OUT/hev-aar/jni/$abi/libhev-socks5-tunnel.so" "$OUT/pkg/lib/$abi/"
  # Exactly the required set, by name -- never a glob that could
  # silently ship fewer (or extra) libraries than preflight saw.
  # x86 ships no jniLibs .so (libgojni only; documented exception).
  for lib in $(required_libs "$abi"); do
    cp "$PROJ/app/src/main/jniLibs/$abi/$lib" "$OUT/pkg/lib/$abi/"
  done
  for lib in $(optional_libs "$abi"); do
    if [ -e "$PROJ/app/src/main/jniLibs/$abi/$lib" ]; then
      cp "$PROJ/app/src/main/jniLibs/$abi/$lib" "$OUT/pkg/lib/$abi/"
    fi
  done
done
cp "$OUT/aar/assets/geoip.dat" "$OUT/aar/assets/geosite.dat" "$OUT/pkg/assets/"
# Shipped Psiphon entries: the pre-packaging gate above already
# verified the real asset against its independent provenance;
# package exactly that file and fail closed if it vanished.
[ -s "$PROJ/app/src/main/assets/psiphon/server-entries.txt" ] \
  || { echo "error: psiphon-server-entries-missing" >&2; exit 1; }
mkdir -p "$OUT/pkg/assets/psiphon"
cp "$PROJ/app/src/main/assets/psiphon/server-entries.txt" "$OUT/pkg/assets/psiphon/server-entries.txt"
# Uniform native modes: engines exec from nativeLibraryDir, so
# every packaged .so is 0755 (libgojni previously shipped
# 0660 from their source archives).
find "$OUT/pkg/lib" -name '*.so' -exec chmod 0755 {} +
find "$OUT/pkg" -exec touch -d "@${SOURCE_DATE_EPOCH:-1704067200}" {} +
cd "$OUT/pkg" && zip -9 -q -X -r "$OUT/unsigned.apk" lib && zip -9 -q -X "$OUT/unsigned.apk" assets/geoip.dat assets/geosite.dat assets/psiphon/server-entries.txt
# Verify the packaged APK itself: every required library for every
# shipped ABI present, and no other native library inside.
APK_LIST="$(unzip -Z1 "$OUT/unsigned.apk")" \
  || { echo "error: cannot list packaged APK" >&2; exit 1; }
for entry in classes.dex assets/geoip.dat assets/geosite.dat assets/psiphon/server-entries.txt; do
  grep -Fxq "$entry" <<<"$APK_LIST" \
    || { echo "error: packaged APK lacks $entry" >&2; exit 1; }
done
EXPECTED_LIBS=""
for abi in $ABIS_LIST; do
  for lib in libgojni.so libhev-socks5-tunnel.so $(required_libs "$abi"); do
    EXPECTED_LIBS="$EXPECTED_LIBS lib/$abi/$lib"
    grep -Fxq "lib/$abi/$lib" <<<"$APK_LIST" \
      || { echo "error: packaged APK lacks lib/$abi/$lib" >&2; exit 1; }
  done
  for lib in $(optional_libs "$abi"); do
    if [ -e "$PROJ/app/src/main/jniLibs/$abi/$lib" ]; then
      EXPECTED_LIBS="$EXPECTED_LIBS lib/$abi/$lib"
      grep -Fxq "lib/$abi/$lib" <<<"$APK_LIST" \
        || { echo "error: packaged APK lacks lib/$abi/$lib" >&2; exit 1; }
    fi
  done
done
while IFS= read -r entry; do
  case "$entry" in
    lib/*/*.so)
      case " $EXPECTED_LIBS " in
        *" $entry "*) ;;
        *) echo "error: packaged APK has unexpected $entry" >&2; exit 1 ;;
      esac ;;
  esac
done <<<"$APK_LIST"
# Reproducibility: rewrite every entry with the fixed
# SOURCE_DATE_EPOCH timestamp (aapt2 resource entries otherwise
# carry build time), preserving order, compression type and
# external attributes. zipalign runs after this, so stored-entry
# alignment is re-established on the normalized archive.
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1704067200}" python3 - "$OUT/unsigned.apk" <<'PYEOF'
import os, sys, time, zipfile
path = sys.argv[1]
epoch = int(os.environ["SOURCE_DATE_EPOCH"])
dt = time.gmtime(epoch)[:6]
if dt[0] < 1980:
    dt = (1980, 1, 1, 0, 0, 0)
zin = zipfile.ZipFile(path)
tmp = path + ".norm"
with zipfile.ZipFile(tmp, "w") as zout:
    for info in zin.infolist():
        data = zin.read(info.filename)
        zi = zipfile.ZipInfo(info.filename, date_time=dt)
        zi.compress_type = info.compress_type
        zi.external_attr = info.external_attr
        zi.create_system = info.create_system
        zout.writestr(zi, data, compresslevel=9)
zin.close()
os.replace(tmp, path)
PYEOF
"$BT/zipalign" -f -P 16 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"
# Verify the packaged APK itself: exact native set,
# stored-.so alignment, and extractNativeLibs=true in the final
# manifest (native executables must extract to nativeLibraryDir).
# shellcheck disable=SC2086
python3 "$PROJ/tools/check-apk.py" "$OUT/aligned.apk" $ABIS_LIST
# No grep -q here: with pipefail its early exit SIGPIPEs aapt2
# and fails the pipeline even on a match.
"$BT/aapt2" dump xmltree "$OUT/aligned.apk" --file AndroidManifest.xml \
  | grep "extractNativeLibs(0x010104ea)=true" > /dev/null \
  || { echo "error: final manifest lacks extractNativeLibs=true" >&2; exit 1; }
# Password via environment reference, never in argv.
"$BT/apksigner" sign --ks "$KS" --ks-pass env:ICYNG_KEYSTORE_PASSWORD --key-pass env:ICYNG_KEYSTORE_PASSWORD \
  --out "$OUT/$APK_BASE" "$OUT/aligned.apk"
SIGNER_OUTPUT="$("$BT/apksigner" verify --print-certs "$OUT/$APK_BASE")"
printf '%s\n' "$SIGNER_OUTPUT"
# apksigner output labels vary by scheme ("Signer #1 ..." vs
# "V3.0 Signer: ..."); collect unique certificate digests.
SIGNER_DIGESTS="$(printf '%s\n' "$SIGNER_OUTPUT" \
  | sed -n 's/.*certificate SHA-256 digest:[[:space:]]*//p' \
  | tr -d ':[:space:]' | tr 'A-F' 'a-f' | sort -u)"
SIGNER_COUNT="$(printf '%s\n' "$SIGNER_DIGESTS" | grep -Ec '^[0-9a-f]{64}$' || true)"
[ "$SIGNER_COUNT" -eq 1 ] || {
  echo "error: expected exactly one signer certificate, found $SIGNER_COUNT" >&2
  rm -f "$OUT/$APK_BASE"; exit 1; }
ACTUAL_SIGNER_SHA256="$SIGNER_DIGESTS"
[ "$ACTUAL_SIGNER_SHA256" = "$EXPECTED_SIGNER_SHA256" ] || {
  echo "error: signer certificate SHA-256 $ACTUAL_SIGNER_SHA256 != expected $EXPECTED_SIGNER_SHA256" >&2
  rm -f "$OUT/$APK_BASE"; exit 1; }
echo "Built: $OUT/$APK_BASE"
