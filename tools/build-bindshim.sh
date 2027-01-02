#!/usr/bin/env bash
# Build IcyNG's own loopback-to-Unix bind shim
# (tools/native/icybindshim.c) as libicybindshim.so in
# jniLibs. The app LD_PRELOADs it into engine child
# processes; it interposes libc bind/connect for libc
# callers (Aether). Go binaries (Psiphon, Hysteria v1)
# use raw syscalls and are NOT effectively shimmed --
# their closure is in-source (unix-socks patches).
# ABIs: arm64-v8a, armeabi-v7a, x86_64 (no x86: same
# exception as the engines it wraps).
# Requires: Android NDK r26d (ANDROID_NDK_HOME).
# All three ABIs are built into a staging dir and verified
# (ELF class + e_machine per ABI, PT_LOAD p_align >= 16KB
# with vaddr/offset congruence) BEFORE any install; each
# install is atomic (temp name + rename), so a failed or
# killed build never leaves a truncated or wrong-ABI .so
# in jniLibs. 16KB alignment is also verified by
# fetch-cores.sh / tools/check-native.py like every library.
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

EXPECTED_NDK_REVISION="26.3.11579264"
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
declare -A TARGET=([arm64-v8a]=aarch64-linux-android29 [armeabi-v7a]=armv7a-linux-androideabi29 [x86_64]=x86_64-linux-android29)
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
for abi in arm64-v8a armeabi-v7a x86_64; do
  mkdir -p "$WORK/out/$abi"
  echo "== build libicybindshim.so $abi"
  "$CLANG_BIN/${TARGET[$abi]}-clang" -O2 -fPIC -shared -Wall -Wextra \
    -Wdate-time -ffile-prefix-map="$PWD=." \
    -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 \
    -Wl,--build-id=none \
    -Wl,-soname,libicybindshim.so \
    -o "$WORK/out/$abi/libicybindshim.so" \
    tools/native/icybindshim.c -ldl
  [ -s "$WORK/out/$abi/libicybindshim.so" ] \
    || { echo "error: empty libicybindshim.so for $abi" >&2; exit 1; }
done
# Verify ALL staged outputs before installing any: ELF
# class + e_machine match the ABI, every PT_LOAD has
# p_align >= 16KB (power of two) with vaddr/offset
# congruence mod p_align, and no segment runs past EOF.
python3 - "$WORK/out" <<'PYEOF'
import struct, sys, pathlib
expected = {  # abi: (ELF class, e_machine)
    "arm64-v8a": (2, 183),    # ELF64, AArch64
    "armeabi-v7a": (1, 40),   # ELF32, ARM
    "x86_64": (2, 62),        # ELF64, x86-64
}
bad = []
for abi, (want_class, want_machine) in expected.items():
    path = pathlib.Path(sys.argv[1]) / abi / "libicybindshim.so"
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
    if phnum == 0 or phoff > len(data) or \
            phoff + phnum * phentsize > len(data):
        bad.append(f"{abi}: truncated program headers"); continue
    loads = 0
    for i in range(phnum):
        off = phoff + i * phentsize
        if struct.unpack("<I", data[off:off+4])[0] != 1:
            continue
        loads += 1
        if want_class == 2:
            p_offset, p_vaddr = struct.unpack(
                "<QQ", data[off+8:off+24])
            p_filesz, p_memsz = struct.unpack(
                "<QQ", data[off+32:off+48])
            p_align = struct.unpack("<Q", data[off+48:off+56])[0]
        else:
            p_offset, p_vaddr = struct.unpack(
                "<II", data[off+4:off+12])
            p_filesz, p_memsz = struct.unpack(
                "<II", data[off+16:off+24])
            p_align = struct.unpack("<I", data[off+28:off+32])[0]
        if p_align < 16384 or (p_align & (p_align - 1)) != 0:
            bad.append(
                f"{abi}: PT_LOAD p_align {p_align:#x} below 16KB "
                "or not a power of two")
        elif p_vaddr % p_align != p_offset % p_align:
            bad.append(
                f"{abi}: PT_LOAD vaddr/offset not congruent "
                f"mod p_align {p_align:#x}")
        if p_filesz > p_memsz or p_offset > len(data) or \
                p_offset + p_filesz > len(data):
            bad.append(f"{abi}: PT_LOAD segment past EOF")
    if loads == 0:
        bad.append(f"{abi}: no PT_LOAD segment")
if bad:
    print("error: bindshim ELF/16KB verification failed: "
          + "; ".join(bad), file=sys.stderr)
    sys.exit(1)
print("bindshim ELF class/machine + 16KB alignment ok "
      "(arm64-v8a, armeabi-v7a, x86_64)")
PYEOF
# Atomic install of the verified staging outputs.
for abi in arm64-v8a armeabi-v7a x86_64; do
  mkdir -p "app/src/main/jniLibs/$abi"
  tmp="app/src/main/jniLibs/$abi/libicybindshim.so.tmp.$$"
  cp "$WORK/out/$abi/libicybindshim.so" "$tmp"
  chmod 755 "$tmp"
  mv -f "$tmp" "app/src/main/jniLibs/$abi/libicybindshim.so"
done
SUMS="app/src/main/jniLibs/bindshim-SHA256SUMS"
{
  echo "# libicybindshim.so -- IcyNG bind shim (tools/native/icybindshim.c)"
  echo "# built with tools/build-bindshim.sh, NDK r26d clang, -O2 -fPIC -shared"
  for abi in arm64-v8a armeabi-v7a x86_64; do
    sha256sum "app/src/main/jniLibs/$abi/libicybindshim.so"
  done
} > "$SUMS.tmp.$$"
mv -f "$SUMS.tmp.$$" "$SUMS"
cat "$SUMS"
echo "Pin these hashes in fetch-cores.sh EXPECTED_BINDSHIM_SHA256,"
echo "app/build.gradle jniPins and NOTICES.md in the same change."
