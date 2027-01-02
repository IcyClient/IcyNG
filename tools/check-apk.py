#!/usr/bin/env python3
"""Verify a packaged APK itself (v3.01): required entries present,
shipped Psiphon entries present and pinned, native libraries exactly the expected set
for the ABIs passed, stored .so entries page-aligned, deflated .so
entries only acceptable because extractNativeLibs=true extracts
them on install (manifest checked by build-manual.sh via aapt2).

Usage: check-apk.py <apk> [ABI ...]
Exit 1 on any failure; prints one line per check.
"""
import hashlib
import json
import os
import re
import struct
import sys
import zipfile

# vc32700: sing-box removed. x86 = libgojni only (no x86
# Aether/Psiphon build upstream); a stale libsingbox.so in the
# APK is an extra entry and fails the exact-set check below.
REQUIRED = {
    "arm64-v8a": ("libgojni.so", "libaether.so", "libpsiphon.so", "libhev-socks5-tunnel.so", "libhysteria1.so", "libicybindshim.so"),
    "armeabi-v7a": ("libgojni.so", "libaether.so", "libpsiphon.so", "libhev-socks5-tunnel.so", "libhysteria1.so", "libicybindshim.so"),
    "x86_64": ("libgojni.so", "libaether.so", "libpsiphon.so", "libhev-socks5-tunnel.so", "libhysteria1.so", "libicybindshim.so"),
    "x86": ("libgojni.so", "libhev-socks5-tunnel.so"),
}
# No optional native libraries: anything beyond REQUIRED is extra.
OPTIONAL = {
    "arm64-v8a": (),
    "armeabi-v7a": (),
    "x86_64": (),
    "x86": (),
}


def elf_16k_problems(data):
    """PT_LOAD p_align/congruence problems of a 64-bit .so.

    The zip-entry alignment check below only proves where the
    entry sits in the APK; this proves the ELF itself is
    16KB-page loadable, the same rule tools/check-native.py
    applies before packaging.
    """
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2:
        return ["NOT-ELF64"]
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    if phnum == 0 or phentsize < 56 or phoff + phnum * phentsize > len(data):
        return ["TRUNCATED-PHDRS"]
    problems = []
    loads = 0
    for i in range(phnum):
        off = phoff + i * phentsize
        if struct.unpack_from("<I", data, off)[0] != 1:
            continue
        loads += 1
        p_offset, p_vaddr = struct.unpack_from("<QQ", data, off + 8)
        p_align = struct.unpack_from("<Q", data, off + 48)[0]
        if p_align < 16384 or (p_align & (p_align - 1)) != 0:
            problems.append("P_ALIGN-%#x" % p_align)
        elif p_vaddr % p_align != p_offset % p_align:
            problems.append("INCONGRUENT")
    if loads == 0:
        problems.append("NO-PT_LOAD")
    return problems


# Every class the manifest instantiates by name (Application
# first) must exist in a packaged dex under that exact name.
# vc32400 shipped without IcyApp (R8 had no Application keep)
# and crashed instantly with ClassNotFoundException; the JVM
# suite only checked manifest/source text, not the dex.
MANIFEST_COMPONENTS = (
    "Lcom/ali/icyng/IcyApp;",
    "Lcom/ali/icyng/MainActivity;",
    "Lcom/ali/icyng/QrScanActivity;",
    "Lcom/ali/icyng/InstallLinkActivity;",
    "Lcom/ali/icyng/TaskerPluginConfigActivity;",
    "Lcom/ali/icyng/IcyWidgetProvider;",
    "Lcom/ali/icyng/UpdateAlarmReceiver;",
    "Lcom/ali/icyng/IcyWidgetActionReceiver;",
    "Lcom/ali/icyng/IcyVpnService;",
    "Lcom/ali/icyng/IcyTileService;",
    "Lcom/ali/icyng/FetchJobService;",
    "Lcom/ali/icyng/SubscriptionFetcher$SubAlarmReceiver;",
    "Lcom/ali/icyng/FreeConfigFetcher$FreeAlarmReceiver;",
    "Lcom/ali/icyng/BootReceiver;",
    "Lcom/ali/icyng/TaskerPluginReceiver;",
    "Lcom/ali/icyng/ShareProvider;",
)

# Android loads only root classes.dex and classes2.dex, classes3.dex,
# ... from an APK. A descriptor appearing in a string pool, in a
# reference, or in an unloaded classesfoo.dex is not a defined class.
DEX_NAME = re.compile(r"^classes(?:[2-9]|[1-9][0-9]+)?\.dex$")


def _u32(data, off):
    if off < 0 or off + 4 > len(data):
        raise ValueError("dex offset out of range")
    return struct.unpack_from("<I", data, off)[0]


def _dex_string(data, off):
    # string_data_item: uleb128 utf16_size, then MUTF-8 bytes + NUL.
    pos = off
    for _ in range(5):
        if pos >= len(data):
            raise ValueError("dex string length out of range")
        byte = data[pos]
        pos += 1
        if not byte & 0x80:
            break
    else:
        raise ValueError("dex string length is not uleb128")
    end = data.find(b"\x00", pos)
    if end < 0:
        raise ValueError("dex string is not NUL-terminated")
    return data[pos:end].decode("utf-8", "surrogateescape")


def defined_classes(data):
    """Return descriptors with an actual class_def_item in one dex."""
    if len(data) < 112 or not data.startswith(b"dex\n") \
            or data[7] != 0:
        raise ValueError("not a dex file")
    if _u32(data, 32) != len(data):
        raise ValueError("dex file_size mismatch")
    if _u32(data, 36) != 112:
        raise ValueError("dex header_size mismatch")
    if _u32(data, 40) != 0x12345678:
        raise ValueError("dex endian tag mismatch")
    string_count = _u32(data, 56)
    string_off = _u32(data, 60)
    type_count = _u32(data, 64)
    type_off = _u32(data, 68)
    class_count = _u32(data, 96)
    class_off = _u32(data, 100)
    if string_off + 4 * string_count > len(data) \
            or type_off + 4 * type_count > len(data) \
            or class_off + 32 * class_count > len(data):
        raise ValueError("dex table out of range")
    strings = [
        _dex_string(data, _u32(data, string_off + 4 * i))
        for i in range(string_count)
    ]
    types = []
    for i in range(type_count):
        descriptor_idx = _u32(data, type_off + 4 * i)
        if descriptor_idx >= string_count:
            raise ValueError("dex type descriptor out of range")
        types.append(strings[descriptor_idx])
    defined = set()
    for i in range(class_count):
        class_idx = _u32(data, class_off + 32 * i)
        if class_idx >= type_count:
            raise ValueError("dex class type out of range")
        defined.add(types[class_idx])
    return defined


REMOVED_DEX_TOKENS = ("singbox", "sing-box", "libsingbox")
# Exact allowlist, each with a migration/cleanup reason:
# "singbox" orphan-folder cleanup + proxy-app heuristic,
# "sing-box" proxy-app heuristic, "singboxUrlTest" legacy
# setting migration. Any other removed-engine string fails.
REMOVED_DEX_ALLOWLIST = {"singbox", "sing-box", "singboxUrlTest"}


def dex_strings(data):
    """Return every string in one dex string table."""
    if len(data) < 112 or not data.startswith(b"dex\n") \
            or data[7] != 0:
        raise ValueError("not a dex file")
    if _u32(data, 32) != len(data):
        raise ValueError("dex file_size mismatch")
    if _u32(data, 36) != 112:
        raise ValueError("dex header_size mismatch")
    if _u32(data, 40) != 0x12345678:
        raise ValueError("dex endian tag mismatch")
    string_count = _u32(data, 56)
    string_off = _u32(data, 60)
    if string_off + 4 * string_count > len(data):
        raise ValueError("dex string table out of range")
    return [
        _dex_string(data, _u32(data, string_off + 4 * i))
        for i in range(string_count)
    ]


def main(argv):
    if len(argv) < 2:
        print("usage: check-apk.py <apk> [ABI ...]", file=sys.stderr)
        return 2
    apk = argv[1]
    abis = argv[2:] or list(REQUIRED)
    for abi in abis:
        if abi not in REQUIRED:
            print("unknown ABI: " + abi, file=sys.stderr)
            return 2
    bad = 0
    with zipfile.ZipFile(apk) as z:
        infos = {i.filename: i for i in z.infolist()}
        names = set(infos)
        for entry in ("classes.dex", "assets/geoip.dat",
                      "assets/geosite.dat", "AndroidManifest.xml"):
            if entry not in names or infos[entry].file_size == 0:
                print(apk, "MISSING", entry)
                bad += 1
        dex_names = sorted(n for n in names if DEX_NAME.match(n))
        if not dex_names:
            print(apk, "MISSING", "classes*.dex")
            bad += 1
        defined = set()
        for dex_name in dex_names:
            try:
                dex_data = z.read(dex_name)
                defined.update(defined_classes(dex_data))
                for value in dex_strings(dex_data):
                    lowered = value.lower()
                    if any(token in lowered
                           for token in REMOVED_DEX_TOKENS) \
                            and value not in REMOVED_DEX_ALLOWLIST:
                        print(apk, "DEX-REMOVED-STRING", dex_name,
                              repr(value))
                        bad += 1
            except (ValueError, struct.error) as exc:
                print(apk, "DEX-PARSE-FAIL", dex_name, exc)
                bad += 1
        prov_path = os.path.join(
            os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))),
            "tools", "psiphon-entries.provenance.json")
        entries_name = "assets/psiphon/server-entries.txt"
        if entries_name not in names \
                or infos[entries_name].file_size == 0:
            print(apk, "psiphon-server-entries-missing")
            bad += 1
        elif not os.path.isfile(prov_path):
            print(apk, "psiphon-server-entries-missing",
                  "provenance")
            bad += 1
        else:
            with open(prov_path, encoding="utf-8") as f:
                prov = json.load(f)
            data = z.read(entries_name)
            if len(data) != prov.get("size"):
                print(apk,
                      "psiphon-server-entries-size-mismatch")
                bad += 1
            elif hashlib.sha256(data).hexdigest() \
                    != prov.get("sha256"):
                print(apk,
                      "psiphon-server-entries-hash-mismatch")
                bad += 1
        for comp in MANIFEST_COMPONENTS:
            if comp not in defined:
                print(apk, "MANIFEST-COMPONENT-MISSING-IN-DEX", comp)
                bad += 1
        expected = set()
        allowed = set()
        for abi in abis:
            for lib in REQUIRED[abi]:
                expected.add("lib/%s/%s" % (abi, lib))
                allowed.add("lib/%s/%s" % (abi, lib))
            for lib in OPTIONAL[abi]:
                allowed.add("lib/%s/%s" % (abi, lib))
        actual = {n for n in names
                  if n.startswith("lib/") and n.endswith(".so")}
        if not expected <= actual or not actual <= allowed:
            print(apk, "NATIVE-SET-MISMATCH",
                  "missing=" + ",".join(sorted(expected - actual)),
                  "extra=" + ",".join(sorted(actual - allowed)))
            bad += 1
        with open(apk, "rb") as fh:
            raw = fh.read()
        for name in sorted(actual):
            info = infos[name]
            if name.split("/")[1] in ("arm64-v8a", "x86_64"):
                for problem in elf_16k_problems(z.read(name)):
                    print(apk, "ELF-16KB", name, problem)
                    bad += 1
            if info.compress_type not in (0, 8):
                print(apk, "BAD-METHOD", name, info.compress_type)
                bad += 1
                continue
            if info.compress_type == 0:
                # Stored .so must start page-aligned (zipalign -P 16)
                # so it can be mmap'd directly on 16KB devices.
                off = info.header_offset
                if raw[off:off + 4] != b"PK\x03\x04":
                    print(apk, "BAD-LOCAL-HEADER", name)
                    bad += 1
                    continue
                nlen, elen = struct.unpack_from("<HH", raw, off + 26)
                data_off = off + 30 + nlen + elen
                if data_off % 16384 != 0:
                    print(apk, "STORED-SO-UNALIGNED", name, data_off)
                    bad += 1
    print(apk, "APK-CHECK", "PASS" if bad == 0 else "FAIL bad=%d" % bad,
          "abis=" + ",".join(abis))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
