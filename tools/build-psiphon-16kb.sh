#!/usr/bin/env bash
# Build libpsiphon.so (psiphon-tunnel-core ConsoleClient) from
# the official pinned source with 16KB page-size alignment and
# install it into jniLibs, replacing the Aether-tarball binary.
#
# Why: the pinned official Aether v2.5.0 tarball (still the
# latest upstream release, rechecked 2026-12-31) ships
# libpsiphon with PT_LOAD p_align=0x1000 on arm64-v8a/x86_64,
# and 3 of 4 LOAD segments are not 16KB-congruent
# (p_vaddr != p_offset mod 0x4000, measured) -- so raising
# p_align alone would produce a malformed ELF and is NOT done.
# The only sound fix is a relink with
# -Wl,-z,max-page-size=16384, which is what this script does,
# using exactly the build recipe Aether v2.5.0 itself uses
# (psiphon-build.sh / release.yml), plus the page-size flags:
#   repo:   github.com/CluvexStudio/psiphon-tunnel-core (fork;
#           Aether needs the fork's transports -- do not
#           substitute Psiphon-Labs upstream)
#   commit: 83aa73b9b982e7421e00117f5b0c5aceb5dda452
#   Go 1.26.4 exactly, NDK r26d, CGO_ENABLED=1, GOFLAGS=-mod=vendor,
#   go build -buildmode=pie -trimpath ./ConsoleClient
# Plus IcyNG's reviewed patch tools/patches/
# psiphon-unix-socks.patch: with ICY_UNIX_DIR set, the
# SOCKS/HTTP listeners and UDP relay bind Unix sockets in
# the app-private dir instead of loopback, fail-closed
# (Go bypasses the LD_PRELOAD bind shim, so the closure
# is in-source). The patch is applied and grep-gated
# below; an unpatched binary is never installed.
# ABIs: arm64-v8a, armeabi-v7a, x86_64 (no x86 upstream).
# Requires: git, Go 1.26.4 exactly (CI pins the same),
# Android NDK r26d (ANDROID_NDK_HOME).
# Fail-closed: wrong commit, missing tool, failed build, or a
# 64-bit output below 16KB / non-congruent / sharing a 16KB
# vaddr page between LOAD segments aborts before install.
# Output hashes: app/src/main/jniLibs/psiphon-SHA256SUMS.
# fetch-cores.sh prefers this aligned build when present and
# gates alignment either way.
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

COMMIT="83aa73b9b982e7421e00117f5b0c5aceb5dda452"
REPO="https://github.com/CluvexStudio/psiphon-tunnel-core.git"
# Pinned toolchain: Go 1.26.4 exactly and NDK r26d, verified, not just
# named in comments. EXPECTED_NDK_REVISION is the Pkg.Revision
# of NDK r26d; the build lane fills it from the official NDK
# release table / the installed source.properties of a verified
# r26d install, in a reviewed change identical in both build
# scripts. Empty aborts below -- an unverified revision value
# is never committed as a placeholder.
EXPECTED_GO_VERSION="go1.26.4"
EXPECTED_NDK_REVISION="26.3.11579264"
check_toolchain() {
  command -v git >/dev/null 2>&1 \
    || { echo "error: git required" >&2; exit 1; }
  command -v go >/dev/null 2>&1 \
    || { echo "error: Go 1.26.4 toolchain required" >&2; exit 1; }
  local go_ver
  go_ver="$(go version | awk '{print $3}')"
  [ "$go_ver" = "$EXPECTED_GO_VERSION" ] \
    || { echo "error: Go $go_ver != pinned $EXPECTED_GO_VERSION exactly" >&2; exit 1; }
  echo "Go: $go_ver"
  if [ -z "$EXPECTED_NDK_REVISION" ]; then
    echo "error: EXPECTED_NDK_REVISION pin is empty;" >&2
    echo "pin the verified NDK r26d Pkg.Revision first" >&2
    exit 1
  fi
  NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
  [ -n "$NDK" ] && [ -f "$NDK/source.properties" ] \
    || { echo "error: ANDROID_NDK_HOME must point to NDK r26d" >&2; exit 1; }
  local ndk_rev
  ndk_rev="$(sed -n 's/^Pkg\.Revision *= *//p' "$NDK/source.properties")"
  [ "$ndk_rev" = "$EXPECTED_NDK_REVISION" ] \
    || { echo "error: NDK revision '$ndk_rev' != pinned r26d '$EXPECTED_NDK_REVISION'" >&2; exit 1; }
  echo "NDK: r26d ($ndk_rev)"
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) HOST_TAG="linux-x86_64" ;;
    Darwin-arm64) HOST_TAG="darwin-arm64" ;;
    Darwin-x86_64) HOST_TAG="darwin-x86_64" ;;
    *) echo "error: unsupported build host $(uname -s)-$(uname -m)" >&2; exit 1 ;;
  esac
  CLANG_BIN="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
  [ -d "$CLANG_BIN" ] \
    || { echo "error: NDK clang dir missing: $CLANG_BIN" >&2; exit 1; }
}
# Atomic install helper: copy to a temp name in the target
# directory, then rename over the destination, so a killed
# build never leaves a truncated .so in jniLibs.
install_atomic() { # src dest
  local tmp="$2.tmp.$$"
  cp "$1" "$tmp"
  chmod 755 "$tmp"
  mv -f "$tmp" "$2"
}
check_toolchain
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
git clone "$REPO" "$WORK/psiphon"
git -C "$WORK/psiphon" checkout --detach "$COMMIT"
GOT="$(git -C "$WORK/psiphon" rev-parse HEAD)"
[ "$GOT" = "$COMMIT" ] || { echo "error: psiphon commit $GOT != pinned $COMMIT" >&2; exit 1; }
echo "psiphon-tunnel-core commit $COMMIT"
# IcyNG unix-socks patch: fail closed if it does not apply
# cleanly to the pinned commit -- never ship an unpatched
# loopback-listener binary as the closed build.
git -C "$WORK/psiphon" apply --check \
  "$PWD/tools/patches/psiphon-unix-socks.patch" \
  || { echo "error: psiphon-unix-socks.patch does not apply to $COMMIT" >&2; exit 1; }
git -C "$WORK/psiphon" apply \
  "$PWD/tools/patches/psiphon-unix-socks.patch"
grep -q "refusing TCP fallback" \
  "$WORK/psiphon/psiphon/net_android_linux.go" \
  || { echo "error: psiphon non-loopback TCP reject missing" >&2; exit 1; }
grep -q "refusing UDP fallback" \
  "$WORK/psiphon/psiphon/socksProxyUDP.go" \
  || { echo "error: psiphon UDP relay reject missing" >&2; exit 1; }
grep -q "icyUnixDatagramConn" \
  "$WORK/psiphon/psiphon/socksProxyUDP.go" \
  || { echo "error: psiphon datagram unlink-on-close wrapper missing" >&2; exit 1; }
grep -q "icyBoundListenerPort" \
  "$WORK/psiphon/psiphon/socksProxy.go" \
  || { echo "error: psiphon bound-port notice missing" >&2; exit 1; }
# No socket pre-remove (steal) may return: the only
# os.Remove(path) allowed is inside icyRemoveOwnSocket
# (identity-checked, close-first wrappers), exactly once
# in socksProxyUDP.go and never in the listener file.
[ "$(grep -c 'os.Remove(path)' "$WORK/psiphon/psiphon/socksProxyUDP.go")" = "1" ] \
  || { echo "error: psiphon identity-checked unlink missing/duplicated" >&2; exit 1; }
if grep -q "os.Remove" "$WORK/psiphon/psiphon/net_android_linux.go"; then
  echo "error: psiphon socket pre-remove/steal present" >&2
  exit 1
fi
grep -q "os.LookupEnv" "$WORK/psiphon/psiphon/socksProxyUDP.go" \
  || { echo "error: psiphon LookupEnv fail-closed missing" >&2; exit 1; }
grep -q "icyValidatedUnixDir" "$WORK/psiphon/psiphon/socksProxyUDP.go" \
  || { echo "error: psiphon unix dir validation missing" >&2; exit 1; }
echo "applied tools/patches/psiphon-unix-socks.patch"
declare -A GOARCH=([arm64-v8a]=arm64 [armeabi-v7a]=arm [x86_64]=amd64)
declare -A TARGET=([arm64-v8a]=aarch64-linux-android29 [armeabi-v7a]=armv7a-linux-androideabi29 [x86_64]=x86_64-linux-android29)
for abi in arm64-v8a armeabi-v7a x86_64; do
  [ -x "$CLANG_BIN/${TARGET[$abi]}-clang" ] \
    || { echo "error: missing NDK clang for $abi" >&2; exit 1; }
  mkdir -p "$WORK/out/$abi" "app/src/main/jniLibs/$abi"
  echo "== build libpsiphon.so $abi"
  (cd "$WORK/psiphon" && \
    CC="$CLANG_BIN/${TARGET[$abi]}-clang" \
    CGO_ENABLED=1 GOOS=android GOARCH="${GOARCH[$abi]}" \
    GOFLAGS=-mod=vendor GOTOOLCHAIN=local GOPROXY=off \
    go build -buildmode=pie -trimpath \
      -ldflags "-s -w -buildid= -checklinkname=0 -extldflags '-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,--build-id=none'" \
      -o "$WORK/out/$abi/libpsiphon.so" ./ConsoleClient)
  [ -s "$WORK/out/$abi/libpsiphon.so" ] \
    || { echo "error: empty libpsiphon.so for $abi" >&2; exit 1; }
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
    path = pathlib.Path(sys.argv[1]) / abi / "libpsiphon.so"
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
    print("error: psiphon ELF/16KB gate failed: " + "; ".join(bad),
          file=sys.stderr)
    sys.exit(1)
print("psiphon ELF class/machine + 16KB alignment ok (all ABIs)")
PYEOF
for abi in arm64-v8a armeabi-v7a x86_64; do
  mkdir -p "app/src/main/jniLibs/$abi"
  install_atomic "$WORK/out/$abi/libpsiphon.so" \
    "app/src/main/jniLibs/$abi/libpsiphon.so"
done
{
  echo "# psiphon-tunnel-core $COMMIT + icyng unix-socks patch built with $(go version), NDK $EXPECTED_NDK_REVISION, -z max-page-size=16384"
  for abi in arm64-v8a armeabi-v7a x86_64; do
    sha256sum "app/src/main/jniLibs/$abi/libpsiphon.so"
  done
} > app/src/main/jniLibs/psiphon-SHA256SUMS.tmp.$$
mv -f app/src/main/jniLibs/psiphon-SHA256SUMS.tmp.$$ \
      app/src/main/jniLibs/psiphon-SHA256SUMS
cat app/src/main/jniLibs/psiphon-SHA256SUMS
echo "aligned libpsiphon installed. Now run fetch-cores.sh (it keeps this build and gates alignment)."
