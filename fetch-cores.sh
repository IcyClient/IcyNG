#!/usr/bin/env bash
# Fetch the official pinned cores that are not inside the source zip and
# verify every SHA-256 before use (hashes recorded in NOTICES.md).
# Usage: bash fetch-cores.sh   (run from the source root)
set -euo pipefail
cd "$(dirname "$0")"
DL="$(mktemp -d)"
trap 'rm -rf "$DL"' EXIT

fetch() { # url file sha256
  echo "== $2"
  curl -fL --proto "=https" --proto-redir "=https" --max-redirs 3 --max-time 600 --max-filesize 300000000 --retry 3 -o "$DL/$2" "$1"
  echo "$3  $DL/$2" | sha256sum -c -
}

# AndroidLibXrayLite v26.12.27 (LGPL-3.0 wrapper / MPL-2.0 Xray-core)
fetch "https://github.com/patterniha/AndroidLibXrayLite/releases/download/v26.12.27/libv2ray.aar" \
  libv2ray.aar b3de4fd0ba66d2d4a0cff38cb9cf3e2e4a4bafd372106be0cc04d4bf1b7826b8
mkdir -p app/libs
cp "$DL/libv2ray.aar" app/libs/libv2ray.aar

# ZXing core 3.5.3 (Apache-2.0), pinned + SHA-256 verified.
fetch "https://repo1.maven.org/maven2/com/google/zxing/core/3.5.3/core-3.5.3.jar" \
  zxing-core.jar 8d8064c1636fdaef7189dd9055c7d59950a8940a12f2293956446ec3c109fd82
cp "$DL/zxing-core.jar" app/libs/zxing-core.jar

# sing-box v1.14.11 official android binaries (GPL-3.0)
declare -A SB=(
  [arm64]=04aa5868820357d39117ae30ac895651338947fa8d4b1c200206ece192258406
  [arm]=ab58bbc2946eca4568e846bb1d03d0198c3d895970c8a8f9ef33e46ccbac4720
  [amd64]=7b19a2b181be2aca66cb909ec45516b61f7057b08554487fab1d0328a0fd56da
  [386]=8c96f1e85d85bea3768b5ece8b1fc999c00d22f14283fc11ae950601eeb4f1b0
)
declare -A ABI=([arm64]=arm64-v8a [arm]=armeabi-v7a [amd64]=x86_64 [386]=x86)
for arch in arm64 arm amd64 386; do
  f="sing-box-1.14.11-android-${arch}.tar.gz"
  fetch "https://github.com/SagerNet/sing-box/releases/download/v1.14.11/${f}" "$f" "${SB[$arch]}"
  mkdir -p "app/src/main/jniLibs/${ABI[$arch]}" "$DL/sb-$arch"
  if tar -tzf "$DL/$f" | grep -Eq '(^/|\.\./)'; then echo "unsafe tar entry in $f" >&2; exit 1; fi
  tar -xzf "$DL/$f" -C "$DL/sb-$arch"
  bin="$(find "$DL/sb-$arch" -type f -name sing-box | sort | head -1)"; [ -n "$bin" ] || { echo "sing-box binary missing in $f" >&2; exit 1; }
  cp "$bin" "app/src/main/jniLibs/${ABI[$arch]}/libsingbox.so"
done

# Aether v2.5.0 tarballs (AGPL-3.0; ship Psiphon GPL-3.0).
# No x86 build exists upstream; x86 reports those engines unavailable.
declare -A AE=(
  [arm64]=24e5ada7cab528da4c876c6686c3b67f3500a70e4a146139f18a620800c12c5f
  [armv7]=15b30531c8357da2181f693cd4d5cc99f17db03b1b8c0f1f3493b41e73ea4581
  [x86_64]=5e821701ff77fb083f36101e3a7ed8417a38c407e204e5ff4b270c08221652df
)
declare -A AEABI=([arm64]=arm64-v8a [armv7]=armeabi-v7a [x86_64]=x86_64)
for arch in arm64 armv7 x86_64; do
  f="aether-android-${arch}.tar.gz"
  fetch "https://github.com/CluvexStudio/Aether/releases/download/v2.5.0/${f}" "$f" "${AE[$arch]}"
  mkdir -p "app/src/main/jniLibs/${AEABI[$arch]}" "$DL/ae-$arch"
  if tar -tzf "$DL/$f" | grep -Eq '(^/|\.\./)'; then echo "unsafe tar entry in $f" >&2; exit 1; fi
  tar -xzf "$DL/$f" -C "$DL/ae-$arch"
  for name in aether psiphon; do
    bin="$(find "$DL/ae-$arch" -type f \( -name "$name" -o -name "lib${name}.so" \) | sort | head -1)"
    [ -n "$bin" ] && cp "$bin" "app/src/main/jniLibs/${AEABI[$arch]}/lib${name}.so"
  done
done

echo "Cores fetched and SHA-256 verified. Now build with build-manual.sh"
echo "or Gradle; signing keystore is never fetched — provide your own."
