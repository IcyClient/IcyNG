#!/usr/bin/env bash
# Build the Hysteria v1 client from pinned official source and
# install it as libhysteria1.so in jniLibs (extra engine for
# hysteria:// v1 profiles; the bundled Xray core is v2-only).
#
# Pinned: apernet/hysteria v1.3.5 (last v1 release, MIT),
# plus IcyNG's reviewed patch tools/patches/
# hysteria1-unix-socks.patch: with ICY_UNIX_DIR set, the
# SOCKS listener + UDP relay bind Unix sockets in the
# app-private dir instead of loopback (Go bypasses the
# LD_PRELOAD bind shim, so the closure is in-source).
# ABIs: arm64-v8a, armeabi-v7a, x86_64 (no x86: same exception
# as Aether/Psiphon/Tor; the engine reports
# NR:hysteria1-engine-missing there).
# Requires: git, Go 1.20.14 exactly (quic-go in v1.3.5
# cannot build on Go >= 1.21; CI pins the same), Android
# NDK r26d (ANDROID_NDK_HOME). The build runs GOPROXY=off
# with -mod=readonly and there is no vendor tree, so all
# modules in app/go.mod must already be present in the
# local Go module cache (e.g. from a prior online
# `go mod download` in app/); a cold cache fails closed
# instead of fetching unpinned code at build time.
#
# First real pinned build: Go 1.20.14 (official tarball
# SHA-256 ff445e48af27f93f66bd949ae060d97991c83e11289009d311f25426258f9c44),
# NDK r26d. Pinned SHA-256 (fetch-cores.sh + NOTICES.md):
#   arm64-v8a   ec3e1e20b965f6307f1ca15f878655f93685208b6885553480332c5139cb5217
#   armeabi-v7a f3e40f67abcbc23f12f065d80519466e6f0a1281327a96b587a89ae207cd0493
#   x86_64      6d39ea1b2357610c3e961d8aa535c8258d418b8bdd308f6c71383f0cafaba403
set -euo pipefail
cd "$(dirname "$0")/.."
# Scrub inherited build environment: a stray CGO_CFLAGS /
# GOMODCACHE / GOFLAGS from the caller must not change the
# pinned build. Reproducibility: fixed SOURCE_DATE_EPOCH
# and no build-id (below).
unset CGO_CFLAGS CGO_CPPFLAGS CGO_CXXFLAGS CGO_LDFLAGS \
  CGO_FFLAGS GOFLAGS GOMODCACHE GOPATH GOROOT GOENV \
  GOWORK GOEXPERIMENT GO111MODULE GCCGO CFLAGS CPPFLAGS \
  CXXFLAGS LDFLAGS
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
export ZERO_AR_DATE=1

TAG="v1.3.5"
# The v1.3.5 tag must resolve to exactly this commit; a moved
# or renamed tag fails closed below instead of building
# silently.
EXPECTED_COMMIT="57c5164854d6cfe00bead730cce731da2babe406"
EXPECTED_NDK_REVISION="26.3.11579264"
REPO="https://github.com/apernet/hysteria.git"
command -v git >/dev/null 2>&1 || { echo "error: git required" >&2; exit 1; }
command -v go >/dev/null 2>&1 || { echo "error: Go toolchain required" >&2; exit 1; }
GO_VER="$(go version | awk '{print $3}')"
[ "$GO_VER" = "go1.20.14" ] \
  || { echo "error: Go $GO_VER != pinned go1.20.14 exactly (quic-go in v1.3.5 cannot build on Go >= 1.21)" >&2; exit 1; }
echo "Go: $GO_VER"
NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
[ -n "$NDK" ] && [ -f "$NDK/source.properties" ] \
  && [ -d "$NDK/toolchains/llvm/prebuilt" ] \
  || { echo "error: ANDROID_NDK_HOME must point to NDK r26d" >&2; exit 1; }
NDK_REV="$(sed -n 's/^Pkg\.Revision *= *//p' "$NDK/source.properties")"
[ "$NDK_REV" = "$EXPECTED_NDK_REVISION" ] \
  || { echo "error: NDK revision '$NDK_REV' != pinned r26d '$EXPECTED_NDK_REVISION'" >&2; exit 1; }
echo "NDK: r26d ($NDK_REV)"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) HOST_TAG="linux-x86_64" ;;
  Darwin-arm64) HOST_TAG="darwin-arm64" ;;
  Darwin-x86_64) HOST_TAG="darwin-x86_64" ;;
  *) echo "error: unsupported build host $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac
CLANG_BIN="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
[ -d "$CLANG_BIN" ] \
  || { echo "error: NDK clang dir missing: $CLANG_BIN" >&2; exit 1; }
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
git clone --depth 1 --branch "$TAG" "$REPO" "$WORK/hysteria"
COMMIT="$(git -C "$WORK/hysteria" rev-parse HEAD)"
[ "$COMMIT" = "$EXPECTED_COMMIT" ] \
  || { echo "error: hysteria $TAG commit $COMMIT != pinned $EXPECTED_COMMIT; refusing to build a moved tag" >&2; exit 1; }
echo "hysteria $TAG commit $COMMIT (pinned, verified)"
# v1 entry point: the app main package. Fail loudly if the
# pinned tag layout differs instead of building the wrong
# package (never silently ship a v2 binary as the v1 engine:
# the tag is v1.3.5 and the CLI/config schema differ).
PKG=""
for cand in ./app/cmd ./app .; do
  if grep -lq "^package main" "$WORK/hysteria/${cand#./}"/*.go 2>/dev/null; then
    PKG="$cand"
    break
  fi
done
[ -n "$PKG" ] || { echo "error: no main package found in $TAG (expected ./app/cmd)" >&2; exit 1; }
echo "hysteria v1 main package: $PKG"
# IcyNG unix-socks patch: fail closed if it does not apply
# cleanly to the pinned tag -- never ship an unpatched
# loopback-listener binary as the closed build.
git -C "$WORK/hysteria" apply --check \
  "$PWD/tools/patches/hysteria1-unix-socks.patch" \
  || { echo "error: hysteria1-unix-socks.patch does not apply to $TAG" >&2; exit 1; }
git -C "$WORK/hysteria" apply \
  "$PWD/tools/patches/hysteria1-unix-socks.patch"
grep -q "ICY_UNIX_DIR" "$WORK/hysteria/app/socks5/server.go" \
  || { echo "error: unix-socks patch not present after apply" >&2; exit 1; }
grep -q "rejected with ICY_UNIX_DIR set; refusing TCP fallback" \
  "$WORK/hysteria/app/socks5/server.go" \
  || { echo "error: hysteria1 non-loopback reject missing" >&2; exit 1; }
# No socket pre-remove (steal) may return: the only
# os.Remove(path) allowed is inside icyRemoveOwnSocket
# (identity-checked, close-first wrappers), exactly once.
[ "$(grep -c 'os.Remove(path)' "$WORK/hysteria/app/socks5/server.go")" = "1" ] \
  || { echo "error: hysteria1 identity-checked unlink missing/duplicated" >&2; exit 1; }
grep -q "os.LookupEnv" "$WORK/hysteria/app/socks5/server.go" \
  || { echo "error: hysteria1 LookupEnv fail-closed missing" >&2; exit 1; }
grep -q "icyUnixDatagramConn" \
  "$WORK/hysteria/app/socks5/server.go" \
  || { echo "error: hysteria1 datagram unlink-on-close wrapper missing" >&2; exit 1; }
grep -q "const udpBufferSize = 65535" \
  "$WORK/hysteria/app/socks5/server.go" \
  || { echo "error: hysteria1 udpBufferSize not 65535 (datagram truncation)" >&2; exit 1; }
echo "applied tools/patches/hysteria1-unix-socks.patch"
declare -A GOARCH=([arm64-v8a]=arm64 [armeabi-v7a]=arm [x86_64]=amd64)
declare -A TARGET=([arm64-v8a]=aarch64-linux-android29 [armeabi-v7a]=armv7a-linux-androideabi29 [x86_64]=x86_64-linux-android29)
for abi in arm64-v8a armeabi-v7a x86_64; do
  mkdir -p "$WORK/out/$abi" "app/src/main/jniLibs/$abi"
  echo "== build libhysteria1.so $abi"
  (cd "$WORK/hysteria" && \
    CC="$CLANG_BIN/${TARGET[$abi]}-clang" \
    CGO_ENABLED=1 GOOS=android GOARCH="${GOARCH[$abi]}" \
    GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off \
    go build -buildmode=pie -trimpath \
      -ldflags "-s -w -buildid= -extldflags '-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,--build-id=none'" \
      -o "$WORK/out/$abi/libhysteria1.so" "$PKG")
  [ -s "$WORK/out/$abi/libhysteria1.so" ] \
    || { echo "error: empty libhysteria1.so for $abi" >&2; exit 1; }
done
# ELF/16KB gate on ALL outputs before install: ELF class +
# e_machine per ABI, EI_DATA little-endian, e_type ET_DYN,
# program-header bounds, every PT_LOAD p_align >= 0x4000
# (power of two) with vaddr/offset congruence mod p_align,
# segment bounds vs EOF, and no two LOAD segments sharing
# a 16KB vaddr page.
python3 - "$WORK/out" <<'PYEOF'
import struct, sys, pathlib
expected = {"arm64-v8a": (2, 183), "armeabi-v7a": (1, 40),
            "x86_64": (2, 62)}
bad = []
for abi, (want_class, want_machine) in expected.items():
    path = pathlib.Path(sys.argv[1]) / abi / "libhysteria1.so"
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        bad.append(f"{abi}: not ELF"); continue
    if data[4] != want_class:
        bad.append(f"{abi}: ELF class {data[4]} != {want_class}")
        continue
    if data[5] != 1:
        bad.append(f"{abi}: not little-endian"); continue
    if struct.unpack("<H", data[16:18])[0] != 3:
        bad.append(f"{abi}: e_type != ET_DYN")
    machine = struct.unpack("<H", data[18:20])[0]
    if machine != want_machine:
        bad.append(f"{abi}: e_machine {machine} != {want_machine}")
    if want_class == 2:
        phoff = struct.unpack("<Q", data[32:40])[0]
        phentsize = struct.unpack("<H", data[54:56])[0]
        phnum = struct.unpack("<H", data[56:58])[0]
    else:
        phoff = struct.unpack("<I", data[28:32])[0]
        phentsize = struct.unpack("<H", data[42:44])[0]
        phnum = struct.unpack("<H", data[44:46])[0]
    if phnum == 0 or phentsize < (56 if want_class == 2 else 32) \
            or phoff > len(data) \
            or phoff + phnum * phentsize > len(data):
        bad.append(f"{abi}: truncated program headers"); continue
    loads = 0
    pages = {}
    for i in range(phnum):
        off = phoff + i * phentsize
        if struct.unpack("<I", data[off:off+4])[0] != 1:
            continue
        loads += 1
        if want_class == 2:
            p_offset, p_vaddr, _pa, p_filesz, p_memsz, p_align = \
                struct.unpack("<QQQQQQ", data[off+8:off+56])
        else:
            p_offset, p_vaddr = struct.unpack(
                "<II", data[off+4:off+12])
            p_filesz, p_memsz = struct.unpack(
                "<II", data[off+16:off+24])
            p_align = struct.unpack("<I", data[off+28:off+32])[0]
        if p_align < 16384 or (p_align & (p_align - 1)) != 0:
            bad.append(f"{abi}: PT_LOAD align {p_align:#x} below 16KB or not power of two")
        elif p_vaddr % p_align != p_offset % p_align:
            bad.append(f"{abi}: PT_LOAD vaddr/offset not congruent mod p_align {p_align:#x}")
        if p_filesz > p_memsz or p_offset > len(data) \
                or p_offset + p_filesz > len(data):
            bad.append(f"{abi}: PT_LOAD segment past EOF")
        for page in range(p_vaddr // 16384,
                          (p_vaddr + max(p_memsz, 1) - 1) // 16384 + 1):
            if page in pages and pages[page] != i:
                bad.append(f"{abi}: LOAD segments share 16KB page {page}")
            pages[page] = i
    if loads == 0:
        bad.append(f"{abi}: no PT_LOAD segment")
if bad:
    print("error: hysteria1 ELF/16KB gate failed: " + "; ".join(bad),
          file=sys.stderr)
    sys.exit(1)
print("hysteria1 ELF class/machine + 16KB alignment ok (all ABIs)")
PYEOF
# Atomic install: temp name in the target directory, then
# rename, so a killed build never leaves a truncated .so.
for abi in arm64-v8a armeabi-v7a x86_64; do
  tmp="app/src/main/jniLibs/$abi/libhysteria1.so.tmp.$$"
  cp "$WORK/out/$abi/libhysteria1.so" "$tmp"
  chmod 755 "$tmp"
  mv -f "$tmp" "app/src/main/jniLibs/$abi/libhysteria1.so"
done
{
  echo "# hysteria $TAG commit $COMMIT + icyng unix-socks patch built with $(go version), NDK $EXPECTED_NDK_REVISION"
  for abi in arm64-v8a armeabi-v7a x86_64; do
    sha256sum "app/src/main/jniLibs/$abi/libhysteria1.so"
  done
} > app/src/main/jniLibs/hysteria1-SHA256SUMS.tmp.$$
mv -f app/src/main/jniLibs/hysteria1-SHA256SUMS.tmp.$$ \
      app/src/main/jniLibs/hysteria1-SHA256SUMS
cat app/src/main/jniLibs/hysteria1-SHA256SUMS
echo "libhysteria1.so installed (pins in fetch-cores.sh HY1_SHA256_*,"
echo "app/build.gradle jniPins and NOTICES.md must match the sums above;"
echo "repin in one reviewed change if they differ), then run fetch-cores.sh."
