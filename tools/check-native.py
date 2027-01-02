#!/usr/bin/env python3
"""Native-library gate: completeness + 16KB page-size alignment.

For every ABI in scope this verifies that each required library is
present, is an ELF of the right class/machine for that ABI, and (for
64-bit ABIs) that every PT_LOAD segment has p_align >= 0x4000 with
p_vaddr == p_offset (mod p_align); a patched p_align without
congruence is invalid and reported, never accepted.

Required libraries:
  arm64-v8a / armeabi-v7a / x86_64:
      libaether.so, libpsiphon.so, libhysteria1.so,
      libicybindshim.so (jniLibs)
      + libgojni.so (inside libv2ray.aar)
      + libhev-socks5-tunnel.so (inside hev-socks5-tunnel.aar)
  Root and Tor were removed: libtor/liblyrebird/root-helper
  libraries are unexpected and fail this gate.
  x86: libgojni.so + libhev-socks5-tunnel.so (AARs) only, no jniLibs .so. Aether/Psiphon have no x86
      build upstream (documented exception) and sing-box was
      removed in vc32700; any jniLibs/x86 .so (incl. a stale
      libsingbox.so) is unexpected and fails.

Usage: check-native.py [ABI ...]   (default: all four ABIs)
       check-native.py --apk <file.apk> [ABI ...]

Source-tree mode without the binaries is OPEN, never a fake
PASS: every missing required library prints MISSING and the
summary is "NATIVE-16KB OPEN bad=N" with exit 1. --apk mode
runs the same ELF/16KB/exact-set checks on the lib/<abi>/
entries inside a packaged APK (static only; nothing is
installed or executed), so an existing APK can be witnessed
even when the source tree carries no binaries.
Scoping to the ABIs a build actually ships is the only selection;
there is no flag, environment variable, or argument that turns a
missing library or a below-16KB library into a pass. Exit 1 if any
required library is missing/malformed/unexpected or any 64-bit .so
is below 0x4000 (tarball libpsiphon is 0x1000/non-congruent,
measured 2026-12-31; tools/build-psiphon-16kb.sh relinks it
aligned and fetch-cores gates it); exit 2 on unknown ABI.
"""
import glob
import os
import struct
import sys
import zipfile

ROOT = os.path.join(os.path.dirname(__file__), "..")
JNILIBS = os.path.join(ROOT, "app/src/main/jniLibs")
AAR = os.path.join(ROOT, "app/libs/libv2ray.aar")
HEV_AAR = os.path.join(ROOT, "app/libs/hev-socks5-tunnel.aar")

# abi -> (ELF class 1=32/2=64, e_machine, required jniLibs)
ABIS = {
    "arm64-v8a": (2, 183, ("libaether.so", "libpsiphon.so", "libhysteria1.so", "libicybindshim.so")),
    "armeabi-v7a": (1, 40, ("libaether.so", "libpsiphon.so", "libhysteria1.so", "libicybindshim.so")),
    "x86_64": (2, 62, ("libaether.so", "libpsiphon.so", "libhysteria1.so", "libicybindshim.so")),
    # Documented exception: no x86 Aether/Psiphon build upstream;
    # sing-box removed in vc32700, so x86 requires no jniLibs .so.
    "x86": (1, 3, ()),  # HY1 has no x86 binary: explicit NR in app
}

OPTIONAL = {
    "arm64-v8a": (),
    "armeabi-v7a": (),
    "x86_64": (),
    "x86": (),
}

bad = 0


def fail(label, why):
    global bad
    bad += 1
    print(label, why)


def check(label, data, elf_class, machine, file_size=None):
    """data: first bytes of the file (header + program headers).
    file_size: real size, for segment-bounds validation."""
    global bad
    if len(data) < 64 or data[:4] != b"\x7fELF":
        fail(label, "not-elf")
        return
    if data[4] != elf_class:
        fail(label, "wrong-elf-class=%d" % data[4])
        return
    if data[5] != 1:  # little-endian only on these ABIs
        fail(label, "not-little-endian")
        return
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != machine:
        fail(label, "wrong-machine=%d" % e_machine)
        return
    if elf_class == 1:
        print(label, "elf32 OK (16KB n/a)")
        return
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    if e_phnum == 0 or e_phentsize < 56:
        fail(label, "no-program-headers")
        return
    if e_phoff + e_phnum * e_phentsize > len(data):
        fail(label, "truncated-program-headers")
        return
    aligns = []
    congruent = True
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack_from("<I", data, off)[0]
        if p_type == 1:  # PT_LOAD
            p_offset = struct.unpack_from("<Q", data, off + 8)[0]
            p_vaddr = struct.unpack_from("<Q", data, off + 16)[0]
            p_filesz = struct.unpack_from("<Q", data, off + 32)[0]
            p_memsz = struct.unpack_from("<Q", data, off + 40)[0]
            p_align = struct.unpack_from("<Q", data, off + 48)[0]
            aligns.append(p_align)
            if p_align > 1 and (p_align & (p_align - 1)) != 0:
                fail(label, "align-not-power-of-two=" + hex(p_align))
                return
            if p_filesz > p_memsz:
                fail(label, "filesz-gt-memsz")
                return
            if file_size is not None and p_offset + p_filesz > file_size:
                fail(label, "segment-past-eof")
                return
            if p_vaddr + p_memsz < p_vaddr:
                fail(label, "vaddr-overflow")
                return
            if p_align > 1 and (p_vaddr - p_offset) % p_align != 0:
                congruent = False
    if not aligns:
        fail(label, "no-PT_LOAD")
        return
    mn = min(aligns)
    ok = mn >= 0x4000 and congruent
    if not ok:
        bad += 1
    print(label, "p_align=" + hex(mn),
          "congruent" if congruent else "INCONGRUENT",
          "OK" if ok else "BELOW-16KB")


APK_EXTRA = ("libgojni.so", "libhev-socks5-tunnel.so")


def main_apk(apk_path, scope):
    """Static check of lib/<abi>/*.so inside a packaged APK."""
    global bad
    for abi in scope:
        if abi not in ABIS:
            print("unknown ABI: %s" % abi, file=sys.stderr)
            return 2
    print("apk=" + apk_path + " scope=" + ",".join(scope))
    try:
        z = zipfile.ZipFile(apk_path)
    except (OSError, zipfile.BadZipFile) as exc:
        print("apk BAD-ZIP", exc)
        return 1
    names = z.namelist()
    for abi in scope:
        elf_class, machine, required = ABIS[abi]
        allowed = set(required) | set(OPTIONAL[abi]) | set(APK_EXTRA)
        if abi == "x86":
            allowed = set(APK_EXTRA)
        present = sorted(
            n.rsplit("/", 1)[-1] for n in names
            if n.startswith("lib/" + abi + "/") and n.endswith(".so"))
        for name in present:
            if name not in allowed:
                fail(abi + " " + name, "UNEXPECTED")
        want = list(required) + list(APK_EXTRA)
        for name in want:
            entry = "lib/%s/%s" % (abi, name)
            label = abi + " " + name
            if entry not in names:
                fail(label, "MISSING (OPEN: not in APK)")
                continue
            info = z.getinfo(entry)
            with z.open(entry) as fh:
                check(label, fh.read(262144), elf_class, machine,
                      info.file_size)
        for name in OPTIONAL[abi]:
            entry = "lib/%s/%s" % (abi, name)
            label = abi + " " + name
            if entry not in names:
                print(label, "OPTIONAL-ABSENT",
                      "(root NR:root-helper-missing)")
            else:
                info = z.getinfo(entry)
                with z.open(entry) as fh:
                    check(label, fh.read(262144), elf_class, machine,
                          info.file_size)
    print("NATIVE-16KB-APK", "PASS" if bad == 0 else "OPEN bad=%d" % bad,
          "scope=" + ",".join(scope))
    return 1 if bad else 0


def main(argv):
    if len(argv) > 1 and argv[1] == "--apk":
        if len(argv) < 3:
            print("usage: check-native.py --apk <file.apk> [ABI ...]",
                  file=sys.stderr)
            return 2
        return main_apk(argv[2], argv[3:] or list(ABIS))
    scope = argv[1:] or list(ABIS)
    for abi in scope:
        if abi not in ABIS:
            print("unknown ABI: %s (known: %s)"
                  % (abi, " ".join(ABIS)), file=sys.stderr)
            return 2
    if len(set(scope)) != len(scope):
        print("duplicate ABI in scope", file=sys.stderr)
        return 2
    print("scope=" + ",".join(scope))
    for abi in scope:
        elf_class, machine, required = ABIS[abi]
        present = sorted(os.path.basename(p) for p in
                         glob.glob(os.path.join(JNILIBS, abi, "*.so")))
        for name in present:
            if name not in required and name not in OPTIONAL[abi]:
                fail(abi + " " + name, "UNEXPECTED")
        for name in OPTIONAL[abi]:
            path = os.path.join(JNILIBS, abi, name)
            label = abi + " " + name
            if not os.path.isfile(path):
                print(label, "OPTIONAL-ABSENT",
                      "(root NR:root-helper-missing)")
            elif os.path.getsize(path) == 0:
                fail(label, "EMPTY-OPTIONAL")
            else:
                with open(path, "rb") as fh:
                    check(label, fh.read(262144), elf_class, machine,
                          os.path.getsize(path))
        for name in required:
            path = os.path.join(JNILIBS, abi, name)
            label = abi + " " + name
            if not os.path.isfile(path) or os.path.getsize(path) == 0:
                fail(label, "MISSING (OPEN: binary not in source tree)")
                continue
            with open(path, "rb") as fh:
                check(label, fh.read(262144), elf_class, machine,
                      os.path.getsize(path))
    if not os.path.isfile(AAR) or os.path.getsize(AAR) == 0:
        fail("aar libv2ray.aar", "MISSING")
    else:
        try:
            with zipfile.ZipFile(AAR) as z:
                names = set(z.namelist())
                for abi in scope:
                    elf_class, machine, _ = ABIS[abi]
                    entry = "jni/%s/libgojni.so" % abi
                    if entry not in names:
                        fail("aar " + entry, "MISSING")
                        continue
                    info = z.getinfo(entry)
                    if info.file_size == 0:
                        fail("aar " + entry, "EMPTY")
                        continue
                    with z.open(entry) as fh:
                        check("aar " + entry, fh.read(262144),
                              elf_class, machine, info.file_size)
        except zipfile.BadZipFile:
            fail("aar libv2ray.aar", "BAD-ZIP")
    if not os.path.isfile(HEV_AAR) or os.path.getsize(HEV_AAR) == 0:
        fail("aar hev-socks5-tunnel.aar", "MISSING")
    else:
        try:
            with zipfile.ZipFile(HEV_AAR) as z:
                names = set(z.namelist())
                if "classes.jar" not in names:
                    fail("aar hev classes.jar", "MISSING")
                for abi in scope:
                    elf_class, machine, _ = ABIS[abi]
                    entry = "jni/%s/libhev-socks5-tunnel.so" % abi
                    if entry not in names:
                        fail("aar " + entry, "MISSING")
                        continue
                    info = z.getinfo(entry)
                    if info.file_size == 0:
                        fail("aar " + entry, "EMPTY")
                        continue
                    with z.open(entry) as fh:
                        check("aar " + entry, fh.read(262144),
                              elf_class, machine, info.file_size)
        except zipfile.BadZipFile:
            fail("aar hev-socks5-tunnel.aar", "BAD-ZIP")
    print("NATIVE-16KB", "PASS" if bad == 0 else "OPEN bad=%d" % bad,
          "scope=" + ",".join(scope))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
