#!/usr/bin/env bash
# Fetch the official pinned cores that are not inside the source zip and
# verify every SHA-256 before use (hashes recorded in NOTICES.md).
# Fail-closed: every required binary must be present exactly once in
# its pinned archive, non-empty, and an ELF; downloads are staged and
# only installed after all of them verify, and the installed tree is
# re-verified before success is reported. A missing aether/psiphon/
# gojni for a required ABI is an error, never a silent skip.
# x86 exception (documented): Aether/Psiphon/Hysteria1/
# bindshim ship no x86 jniLibs binary, so x86 requires only
# libgojni + libhev-socks5-tunnel from the AARs (those engines
# report unavailable/NR on x86). sing-box was removed in vc32700: a stale
# libsingbox.so left in jniLibs is an unexpected library and
# aborts below -- delete it, it is never shipped again.
# Usage: bash fetch-cores.sh   (run from the source root)
set -euo pipefail
# Assets gate: the only source asset that may ship is the
# pinned Psiphon server-entries file; any other non-directory
# entry (regular file, symlink, fifo, socket, device) means
# the tree is not the pinned one.
if [ -d app/src/main/assets ]; then
  extra_asset="$(find app/src/main/assets ! -type d \
      ! -path 'app/src/main/assets/psiphon/server-entries.txt' \
      -print -quit)"
  [ -z "$extra_asset" ] || {
    echo "unexpected asset file: $extra_asset" >&2
    exit 1
  }
  if [ -e app/src/main/assets/psiphon/server-entries.txt ] && \
     [ ! -f app/src/main/assets/psiphon/server-entries.txt ]; then
    echo "psiphon entries asset is not a regular file" >&2
    exit 1
  fi
fi
cd "$(dirname "$0")"
DL="$(mktemp -d)"
trap 'rm -rf "$DL"' EXIT
STAGE="$DL/stage"
mkdir -p "$STAGE/app/libs"
for abi in arm64-v8a armeabi-v7a x86_64 x86; do
  mkdir -p "$STAGE/jniLibs/$abi"
done

fetch() { # url file sha256
  echo "== $2"
  curl -fL --proto "=https" --proto-redir "=https" --max-redirs 3 --max-time 600 --max-filesize 300000000 --retry 3 -o "$DL/$2" "$1"
  echo "$3  $DL/$2" | sha256sum -c -
}

elf_magic() { # file: non-empty and starts with the ELF magic
  [ -s "$1" ] && [ "$(head -c 4 "$1")" = "$(printf '\177ELF')" ]
}


# Pinned self-built 16KB binaries (final2; LOAD align 16384).
# Source patch carries pins + SHA256SUMS only; the .so files
# themselves travel in the pinned fetch / changed-files
# artifact, never embedded in the text source patch.
# libhysteria1.so (apernet/hysteria v1.3.5 + unix-socks patch):
HY1_SHA256_arm64_v8a="ec3e1e20b965f6307f1ca15f878655f93685208b6885553480332c5139cb5217"
HY1_SHA256_armeabi_v7a="f3e40f67abcbc23f12f065d80519466e6f0a1281327a96b587a89ae207cd0493"
HY1_SHA256_x86_64="6d39ea1b2357610c3e961d8aa535c8258d418b8bdd308f6c71383f0cafaba403"
# libpsiphon.so (pinned commit + unix-socks patch, 16KB):
PSIPHON_SHA256_arm64_v8a="8363b11afdc909cbf82c128412c6d01a07cc84ca70a0f9f9eb50154de72b41f0"
PSIPHON_SHA256_armeabi_v7a="1108ad78addc895aaa822d933b341c32f26bc1c0cc0f767d2f09ae80337dfcb1"
PSIPHON_SHA256_x86_64="c81ccd01a68f17441e5d64ece82c9e9d30b2e3c23998ed941d6784d89a091bf9"
# libicybindshim.so (tools/native/icybindshim.c):
EXPECTED_BINDSHIM_SHA256_arm64_v8a="945e8b1b721671dd94d7257dab6bc20812d6360987e71a883635567743618ef4"
EXPECTED_BINDSHIM_SHA256_armeabi_v7a="f9b39122a68adeee6718180c235f40594c46bc350bd7e8d77f917381f16308c5"
EXPECTED_BINDSHIM_SHA256_x86_64="16ca9bc6a7da54fc7635ac63de114515cf79349e88f901494a31d71dbdab92a8"

required_libs() { # abi -> required jniLibs .so names, space separated
  case "$1" in
    x86) echo "" ;;
    *) echo "libaether.so libpsiphon.so libhysteria1.so libicybindshim.so" ;;
  esac
}
optional_libs() { # abi -> optional jniLibs .so names (root helper)
  case "$1" in
    x86) echo "" ;;
    *) echo "" ;;
  esac
}
# Canonical native set (identical in fetch-cores, build-manual,
# check-native, check-apk, Gradle verifyNativeLibs, generate-sbom):
# required = libaether libpsiphon libhysteria1 libicybindshim
# (arm64-v8a/armeabi-v7a/x86_64 jniLibs) + libgojni
# + libhev-socks5-tunnel (AARs, all four ABIs); x86 jniLibs none.
# Root and Tor were removed: no libtor/liblyrebird/root-helper
# library is fetched, required or allowed (unexpected .so fails).
# Self-built cores (relinked libpsiphon, libhysteria1, bindshim)
# are hash-pinned in reviewed source below and in app/build.gradle
# jniPins and NOTICES.md, one value per library/ABI everywhere.
declare -A EXPECTED_PSIPHON_SHA256=(
  [arm64-v8a]="8363b11afdc909cbf82c128412c6d01a07cc84ca70a0f9f9eb50154de72b41f0"
  [armeabi-v7a]="1108ad78addc895aaa822d933b341c32f26bc1c0cc0f767d2f09ae80337dfcb1"
  [x86_64]="c81ccd01a68f17441e5d64ece82c9e9d30b2e3c23998ed941d6784d89a091bf9"
)
PSIPHON_COMMIT="83aa73b9b982e7421e00117f5b0c5aceb5dda452"

elf_arch_ok() { # file abi: ELF class + e_machine match the ABI
  local hex cls mach want_cls want_mach
  hex="$(od -An -tx1 -N20 "$1" | tr -d ' \n')"
  [ "${#hex}" -eq 40 ] || return 1
  cls="${hex:8:2}"
  # e_machine is little-endian at offset 18.
  mach=$((16#${hex:38:2}${hex:36:2}))
  case "$2" in
    arm64-v8a)   want_cls=02; want_mach=183 ;;
    armeabi-v7a) want_cls=01; want_mach=40 ;;
    x86_64)      want_cls=02; want_mach=62 ;;
    x86)         want_cls=01; want_mach=3 ;;
    *) return 1 ;;
  esac
  [ "$cls" = "$want_cls" ] && [ "$mach" -eq "$want_mach" ]
}

verify_pinned() { # lib abi expected_sha256 origin_hint
  local lib="$1" abi="$2" expected="$3" hint="$4"
  local f="app/src/main/jniLibs/$abi/$lib"
  if ! [[ "$expected" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: no pinned SHA-256 for $abi/$lib in fetch-cores.sh;" >&2
    echo "$hint, then pin the real hash in EXPECTED_*_SHA256" >&2
    echo "above and in app/build.gradle jniPins (reviewed change)" >&2
    exit 1
  fi
  elf_magic "$f" || { echo "missing/invalid $f ($hint first)" >&2; exit 1; }
  elf_arch_ok "$f" "$abi" || {
    echo "error: $f ELF class/e_machine does not match $abi" >&2; exit 1; }
  local actual
  actual="$(sha256sum "$f" | awk '{print $1}')"
  [ "$actual" = "$expected" ] || {
    echo "error: $f SHA-256 $actual != pinned $expected" >&2
    echo "refusing unpinned binary; rebuild/supply the pinned" >&2
    echo "artifact or update the pin in a reviewed change" >&2
    exit 1
  }
}

verify_selfbuilt() { # lib abi sums header_needle build_script expected
  local lib="$1" abi="$2" sums="$3" needle="$4" script="$5" expected="$6"
  local f="app/src/main/jniLibs/$abi/$lib"
  verify_pinned "$lib" "$abi" "$expected" "build it with $script"
  [ -s "$sums" ] || { echo "error: missing $sums (run $script first)" >&2; exit 1; }
  grep -Fq "$needle" "$sums" \
    || { echo "error: $sums header lacks '$needle'; not output of $script" >&2; exit 1; }
  local entries
  entries="$(awk -v p="$f" '$2 == p {print $1}' "$sums")"
  [ "$entries" = "$expected" ] || {
    echo "error: $sums entry for $f is '$entries', expected pinned $expected" >&2
    exit 1
  }
}

# Unexpected pre-existing native libraries abort before anything is
# installed: the build ships exactly the required set, so a stray
# .so means the tree is not the pinned one.
for dir in app/src/main/jniLibs/*/; do
  [ -d "$dir" ] || continue
  abi="$(basename "$dir")"
  case "$abi" in
    arm64-v8a|armeabi-v7a|x86_64|x86) ;;
    *) echo "unexpected jniLibs ABI directory: $dir" >&2; exit 1 ;;
  esac
  for f in "$dir"*.so; do
    [ -e "$f" ] || continue
    case " $(required_libs "$abi") $(optional_libs "$abi") " in
      *" $(basename "$f") "*) ;;
      *) echo "unexpected native library: $f" >&2; exit 1 ;;
    esac
  done
done

# AndroidLibXrayLite v26.12.30 (LGPL-3.0 wrapper / MPL-2.0 Xray-core)
fetch "https://github.com/patterniha/AndroidLibXrayLite/releases/download/v26.12.30/libv2ray.aar" \
  libv2ray.aar 0fe8b1443d95279971128b66e5973e4e1dc88e3a7f68bcd896006d9afe9d7309
AAR_LIST="$(unzip -Z1 "$DL/libv2ray.aar")" \
  || { echo "cannot list libv2ray.aar" >&2; exit 1; }
for entry in classes.jar assets/geoip.dat assets/geosite.dat \
             jni/arm64-v8a/libgojni.so jni/armeabi-v7a/libgojni.so \
             jni/x86_64/libgojni.so jni/x86/libgojni.so; do
  grep -Fxq "$entry" <<<"$AAR_LIST" \
    || { echo "libv2ray.aar lacks $entry" >&2; exit 1; }
  entry_size="$(unzip -p "$DL/libv2ray.aar" "$entry" | wc -c)"
  [ "$entry_size" -gt 0 ] \
    || { echo "libv2ray.aar entry $entry is empty" >&2; exit 1; }
done
cp "$DL/libv2ray.aar" "$STAGE/app/libs/libv2ray.aar"

# ZXing core 3.6.0 (Apache-2.0), pinned + SHA-256 verified.
fetch "https://repo1.maven.org/maven2/com/google/zxing/core/3.6.0/core-3.6.0.jar" \
  zxing-core.jar 79f35eddfe9d72b3a0c84324a712d6fd4c14263e34cff15cb2ab1f3fad6e5392
[ -s "$DL/zxing-core.jar" ] || { echo "zxing-core.jar is empty" >&2; exit 1; }
cp "$DL/zxing-core.jar" "$STAGE/app/libs/zxing-core.jar"

# hev-socks5-tunnel 2.21.0 (MIT), official prebuilt Android AAR,
# pinned + SHA-256 verified (vc32800 Hev TUN). All four ABIs;
# 64-bit .so PT_LOAD p_align=0x4000 (measured on the pinned AAR).
fetch "https://github.com/heiher/hev-socks5-tunnel/releases/download/2.21.0/hev-socks5-tunnel.aar" \
  hev-socks5-tunnel.aar 1bbdf035cf1185bcff63a3c8396b4949cff8cf385023d3f4d16dff786902ad34
HEV_LIST="$(unzip -Z1 "$DL/hev-socks5-tunnel.aar")" \
  || { echo "cannot list hev-socks5-tunnel.aar" >&2; exit 1; }
for entry in classes.jar jni/arm64-v8a/libhev-socks5-tunnel.so \
             jni/armeabi-v7a/libhev-socks5-tunnel.so \
             jni/x86_64/libhev-socks5-tunnel.so \
             jni/x86/libhev-socks5-tunnel.so; do
  grep -Fxq "$entry" <<<"$HEV_LIST" \
    || { echo "hev-socks5-tunnel.aar lacks $entry" >&2; exit 1; }
  entry_size="$(unzip -p "$DL/hev-socks5-tunnel.aar" "$entry" | wc -c)"
  [ "$entry_size" -gt 0 ] \
    || { echo "hev-socks5-tunnel.aar entry $entry is empty" >&2; exit 1; }
done
cp "$DL/hev-socks5-tunnel.aar" "$STAGE/app/libs/hev-socks5-tunnel.aar"

extract_tar() { # archive destdir
  # Capture listings first: `tar | grep -q` under pipefail can
  # report tar's SIGPIPE instead of grep's match and let an unsafe
  # or link entry through.
  local listing verbose
  listing="$(tar -tzf "$1")" || { echo "cannot list $1" >&2; exit 1; }
  if grep -Eq '(^/|\.\./)' <<<"$listing"; then echo "unsafe tar entry in $1" >&2; exit 1; fi
  verbose="$(tar -tvzf "$1")" || { echo "cannot list $1" >&2; exit 1; }
  if grep -Eq '^[lh]' <<<"$verbose"; then echo "link entry in $1" >&2; exit 1; fi
  mkdir -p "$2"
  tar --no-same-owner --no-same-permissions -xzf "$1" -C "$2"
}

# Aether v2.5.0 tarballs (AGPL-3.0; ship Psiphon GPL-3.0).
# No x86 build exists upstream; x86 reports those engines unavailable.
# Both binaries are required in every tarball: a tarball without
# aether or without psiphon fails here instead of shipping an APK
# whose engine silently cannot start.
declare -A AE=(
  [arm64]=24e5ada7cab528da4c876c6686c3b67f3500a70e4a146139f18a620800c12c5f
  [armv7]=15b30531c8357da2181f693cd4d5cc99f17db03b1b8c0f1f3493b41e73ea4581
  [x86_64]=5e821701ff77fb083f36101e3a7ed8417a38c407e204e5ff4b270c08221652df
)
declare -A AEABI=([arm64]=arm64-v8a [armv7]=armeabi-v7a [x86_64]=x86_64)
for arch in arm64 armv7 x86_64; do
  f="aether-android-${arch}.tar.gz"
  fetch "https://github.com/CluvexStudio/Aether/releases/download/v2.5.0/${f}" "$f" "${AE[$arch]}"
  extract_tar "$DL/$f" "$DL/ae-$arch"
  # Tarball layout (v2.5.0, hash-pinned above): aether at the root,
  # Psiphon at pt/psiphon-tunnel-core. Installed jniLibs names stay
  # libaether.so / libpsiphon.so.
  for pair in "aether:aether" "psiphon:pt/psiphon-tunnel-core"; do
    name="${pair%%:*}"; rel="${pair#*:}"
    mapfile -t bins < <(find "$DL/ae-$arch" -type f -path "*/$rel" | sort)
    [ "${#bins[@]}" -eq 1 ] \
      || { echo "$name binary count ${#bins[@]} in $f (expected exactly 1)" >&2; exit 1; }
    elf_magic "${bins[0]}" || { echo "$name binary in $f is empty or not an ELF" >&2; exit 1; }
    cp "${bins[0]}" "$STAGE/jniLibs/${AEABI[$arch]}/lib${name}.so"
  done
done

# Self-built core: Hysteria v1 has no official Android binary
# in any v1 release; it is built from pinned official source
# (v1.3.5, MIT, no gpl tag) by tools/build-hysteria1.sh before
# fetch-cores. Missing/invalid aborts with the script name --
# a build without it must never silently claim hysteria://
# support or dial it as hy2.
declare -A HY1_PIN=(
  [arm64-v8a]="$HY1_SHA256_arm64_v8a"
  [armeabi-v7a]="$HY1_SHA256_armeabi_v7a"
  [x86_64]="$HY1_SHA256_x86_64"
)
declare -A BINDSHIM_PIN=(
  [arm64-v8a]="$EXPECTED_BINDSHIM_SHA256_arm64_v8a"
  [armeabi-v7a]="$EXPECTED_BINDSHIM_SHA256_armeabi_v7a"
  [x86_64]="$EXPECTED_BINDSHIM_SHA256_x86_64"
)
for abi in arm64-v8a armeabi-v7a x86_64; do
  f="app/src/main/jniLibs/$abi/libhysteria1.so"
  elf_magic "$f" || { echo "missing/invalid $f (run tools/build-hysteria1.sh first)" >&2; exit 1; }
  verify_pinned libhysteria1.so "$abi" "${HY1_PIN[$abi]}" \
    "build it with tools/build-hysteria1.sh"
  cp "$f" "$STAGE/jniLibs/$abi/libhysteria1.so"
  # Bind shim (IcyNG's own, tools/native/icybindshim.c): required
  # wherever Aether/Psiphon/Hysteria1 run; without it those
  # engines fail closed NR:bindshim-missing, so it is staged and
  # hash-verified exactly like the other required libraries.
  f="app/src/main/jniLibs/$abi/libicybindshim.so"
  elf_magic "$f" || { echo "missing/invalid $f (run tools/build-bindshim.sh first)" >&2; exit 1; }
  verify_pinned libicybindshim.so "$abi" "${BINDSHIM_PIN[$abi]}" \
    "build it with tools/build-bindshim.sh"
  cp "$f" "$STAGE/jniLibs/$abi/libicybindshim.so"
done

# 16KB-aligned libpsiphon: the Aether v2.5.0 tarball binary is
# p_align=0x1000 and not 16KB-congruent on arm64/x86_64
# (measured; raising p_align alone would malform the ELF).
# tools/build-psiphon-16kb.sh relinks the pinned official
# source with -z max-page-size=16384; when its output is
# present in jniLibs it is preferred over the tarball binary.
# The alignment gate below runs either way and fails closed
# naming the script -- fetch never reports success with a
# below-16KB 64-bit library staged.
# Presence of the sums file is the claim "the self-built relink
# is installed"; that claim is verified for ALL THREE ABIs
# against the pins above and any mismatch aborts instead of
# silently downgrading to (or mixing with) the tarball binary.
# No sums file at all: the tarball binary stays staged and the
# 16KB gate below fails closed naming the build script.
if [ -e app/src/main/jniLibs/psiphon-SHA256SUMS ]; then
  for abi in arm64-v8a armeabi-v7a x86_64; do
    verify_selfbuilt libpsiphon.so "$abi" \
      app/src/main/jniLibs/psiphon-SHA256SUMS "$PSIPHON_COMMIT" \
      tools/build-psiphon-16kb.sh "${EXPECTED_PSIPHON_SHA256[$abi]}"
    cp "app/src/main/jniLibs/$abi/libpsiphon.so" \
       "$STAGE/jniLibs/$abi/libpsiphon.so"
    echo "libpsiphon $abi: using pinned self-built 16KB build (SHA-256 verified)"
  done
fi

# (Root helper handled above: optional, all-or-none, pinned when
# present; never invented or copied from the hev AAR, which has
# a different role/ABI set.)
# The staged set must be exactly the required set per ABI: an
# unexpected staged .so is an error, not a passenger.
for abi in arm64-v8a armeabi-v7a x86_64 x86; do
  for f in "$STAGE/jniLibs/$abi/"*.so; do
    [ -e "$f" ] || continue
    case " $(required_libs "$abi") $(optional_libs "$abi") " in
      *" $(basename "$f") "*) ;;
      *) echo "unexpected staged native library: $f" >&2; exit 1 ;;
    esac
  done
  for lib in $(required_libs "$abi"); do
    elf_magic "$STAGE/jniLibs/$abi/$lib" \
      || { echo "staged library missing/empty/not ELF: $abi/$lib" >&2; exit 1; }
    elf_arch_ok "$STAGE/jniLibs/$abi/$lib" "$abi" \
      || { echo "staged library ELF class/e_machine mismatch: $abi/$lib" >&2; exit 1; }
  done
done
# 16KB gate over every staged 64-bit library, jniLibs AND the
# .so entries inside the staged AARs (libgojni, hev).
python3 - "$STAGE" <<'PYEOF'
import pathlib, struct, sys, zipfile
stage = pathlib.Path(sys.argv[1])
bad = []
def check(label, data):
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2:
        bad.append(f"{label}: not ELF64"); return
    phoff = struct.unpack("<Q", data[32:40])[0]
    phentsize = struct.unpack("<H", data[54:56])[0]
    phnum = struct.unpack("<H", data[56:58])[0]
    if phnum == 0 or phentsize < 56 or phoff + phnum * phentsize > len(data):
        bad.append(f"{label}: truncated program headers"); return
    loads = 0
    for i in range(phnum):
        off = phoff + i * phentsize
        if struct.unpack("<I", data[off:off+4])[0] != 1:
            continue
        loads += 1
        p_offset, p_vaddr = struct.unpack("<QQ", data[off+8:off+24])
        p_align = struct.unpack("<Q", data[off+48:off+56])[0]
        if p_align < 16384 or p_vaddr % 16384 != p_offset % 16384:
            bad.append(f"{label}: PT_LOAD align {p_align:#x} / congruence fails 16KB")
            break
    if loads == 0:
        bad.append(f"{label}: no PT_LOAD segment")
for abi in ("arm64-v8a", "x86_64"):
    for path in sorted((stage / "jniLibs" / abi).glob("*.so")):
        check(f"{abi}/{path.name}", path.read_bytes())
    for aar_name in ("libv2ray.aar", "hev-socks5-tunnel.aar"):
        with zipfile.ZipFile(stage / "app/libs" / aar_name) as z:
            for name in sorted(z.namelist()):
                if name.startswith(f"jni/{abi}/") and name.endswith(".so"):
                    check(f"{aar_name}!{name}", z.read(name))
if bad:
    print("error: 16KB alignment gate failed: " + "; ".join(bad), file=sys.stderr)
    print("hint: run tools/build-psiphon-16kb.sh (and tools/build-hysteria1.sh) first, then fetch-cores.sh", file=sys.stderr)
    sys.exit(1)
print("16KB alignment ok for staged arm64-v8a/x86_64 jniLibs + AAR libraries")
PYEOF

# Install is per-file atomic (copy to a temp name in the target
# directory, hash-check the copy, rename over the destination)
# with a full backup of every replaced file: any failure during
# install or post-install verification restores the previous
# tree instead of leaving a mixed one.
BACKUP="$DL/backup"
mkdir -p "$BACKUP"
INSTALLED=()
install_file() { # staged dest
  local staged="$1" dest="$2" tmp
  mkdir -p "$(dirname "$dest")"
  tmp="$dest.tmp.$$"
  cp "$staged" "$tmp" || { rm -f "$tmp"; return 1; }
  case "$dest" in *.so) chmod 755 "$tmp" ;; esac
  if [ "$(sha256sum "$tmp" | awk '{print $1}')" \
       != "$(sha256sum "$staged" | awk '{print $1}')" ]; then
    rm -f "$tmp"
    echo "error: staged copy corrupted installing $dest" >&2
    return 1
  fi
  mkdir -p "$BACKUP/$(dirname "$dest")"
  if [ -e "$dest" ]; then
    cp -p "$dest" "$BACKUP/$dest" || { rm -f "$tmp"; return 1; }
  else
    : > "$BACKUP/$dest.absent"
  fi
  mv -f "$tmp" "$dest" || return 1
  INSTALLED+=("$dest")
}
rollback_install() {
  local dest
  for dest in "${INSTALLED[@]}"; do
    if [ -e "$BACKUP/$dest.absent" ]; then
      rm -f "$dest"
    elif [ -e "$BACKUP/$dest" ]; then
      cp -p "$BACKUP/$dest" "$dest.tmp.$$" \
        && mv -f "$dest.tmp.$$" "$dest"
    fi
  done
}
install_all() {
  install_file "$STAGE/app/libs/libv2ray.aar" app/libs/libv2ray.aar || return 1
  install_file "$STAGE/app/libs/zxing-core.jar" app/libs/zxing-core.jar || return 1
  install_file "$STAGE/app/libs/hev-socks5-tunnel.aar" app/libs/hev-socks5-tunnel.aar || return 1
  local abi lib
  for abi in arm64-v8a armeabi-v7a x86_64 x86; do
    for lib in $(required_libs "$abi") $(optional_libs "$abi"); do
      [ -e "$STAGE/jniLibs/$abi/$lib" ] || continue
      install_file "$STAGE/jniLibs/$abi/$lib" \
        "app/src/main/jniLibs/$abi/$lib" || return 1
    done
  done
}
if ! install_all; then
  echo "error: install failed; rolling back to the previous tree" >&2
  rollback_install
  exit 1
fi
verify_installed() { # staged dest
  [ -s "$2" ] && [ "$(sha256sum "$1" | awk '{print $1}')" \
                   = "$(sha256sum "$2" | awk '{print $1}')" ]
}
post_ok=1
verify_installed "$STAGE/app/libs/libv2ray.aar" app/libs/libv2ray.aar || post_ok=0
verify_installed "$STAGE/app/libs/zxing-core.jar" app/libs/zxing-core.jar || post_ok=0
verify_installed "$STAGE/app/libs/hev-socks5-tunnel.aar" app/libs/hev-socks5-tunnel.aar || post_ok=0
for abi in arm64-v8a armeabi-v7a x86_64 x86; do
  for lib in $(required_libs "$abi") $(optional_libs "$abi"); do
    [ -e "$STAGE/jniLibs/$abi/$lib" ] || continue
    verify_installed "$STAGE/jniLibs/$abi/$lib" \
      "app/src/main/jniLibs/$abi/$lib" || post_ok=0
  done
done
if [ "$post_ok" -ne 1 ]; then
  echo "error: installed tree differs from staged set; rolling back" >&2
  rollback_install
  exit 1
fi
if ! python3 tools/check-native.py; then
  echo "error: installed tree failed tools/check-native.py; rolling back" >&2
  rollback_install
  exit 1
fi

echo "Cores fetched, SHA-256 verified, and installed complete:"
echo "  libgojni (aar) for arm64-v8a/armeabi-v7a/x86_64/x86"
echo "  libaether + libpsiphon for arm64-v8a/armeabi-v7a/x86_64 (no x86 upstream)"
echo "  libhev-socks5-tunnel (aar) for arm64-v8a/armeabi-v7a/x86_64/x86"
echo "  libhysteria1 + libicybindshim for arm64-v8a/armeabi-v7a/x86_64"
echo "Now build with build-manual.sh (it enforces the same completeness"
echo "plus the 16KB native gate) or Gradle; signing keystore is never"
echo "fetched — provide your own."

