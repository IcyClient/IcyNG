#!/usr/bin/env python3
"""Generate a CycloneDX-style SBOM + binary manifest for IcyNG.

Lists every bundled binary (native cores per ABI, libv2ray.aar,
zxing) with size and SHA-256 computed from the actual files, plus
the pinned upstream versions/licenses from NOTICES.md. Run per
build; output is evidence, not a claim of reproducibility.

Usage: tools/generate-sbom.py [output.json]
       tools/generate-sbom.py --pins [output.json]

--pins (fix2open): source-tree SBOM without binaries. Native
components come from the SHA-256 pin tables that every gate
already enforces (app/build.gradle jniPins/archivePins, the
same values as fetch-cores.sh/NOTICES.md), marked
icyng:evidence=pin; no size is invented for a binary that is
not in the tree. Files that ARE in the tree (fonts, zxing)
are hashed from disk. The default mode stays fail-closed on
missing binaries and is the per-build evidence.
"""
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

COMPONENTS = [
    ("libaether.so", "Aether", "2.5.0", "AGPL-3.0-only"),
    # Version is the pinned source commit, filled in main() from
    # tools/build-psiphon-16kb.sh; never "bundled".
    ("libpsiphon.so", "psiphon-tunnel-core (CluvexStudio fork, relinked)",
     None, "GPL-3.0-only"),
    ("libhysteria1.so", "Hysteria v1 client", "1.3.5", "MIT"),
    # IcyNG's own bind shim (tools/native/icybindshim.c).
    ("libicybindshim.so", "icybindshim (IcyNG)", "bundled",
     "GPL-3.0-only"),
]
OPTIONAL = set()


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def kotlin_version():
    """Kotlin version from app/build.gradle, never hardcoded here.

    Plugin and stdlib declarations must agree; either missing or
    disagreeing is an error, not a guessed SBOM entry.
    """
    gradle = _read("app/build.gradle")
    plugin = re.search(
        r"org\.jetbrains\.kotlin\.android'\s+version\s+'([^']+)'", gradle)
    stdlib = re.search(
        r"org\.jetbrains\.kotlin:kotlin-stdlib:([0-9][^'\"]*)", gradle)
    if not plugin or not stdlib:
        raise ValueError("Kotlin version not found in app/build.gradle")
    if plugin.group(1) != stdlib.group(1):
        raise ValueError(
            "Kotlin plugin %s != kotlin-stdlib %s in app/build.gradle"
            % (plugin.group(1), stdlib.group(1)))
    return plugin.group(1)


def pinned_commit(script_rel):
    """Read the COMMIT="..." pin from a build script (one source).

    An empty or missing pin is an error: the SBOM must not be
    generated for a self-built core whose source is unpinned.
    """
    m = re.search(r'^COMMIT="([0-9a-f]{40})"', _read(script_rel), re.M)
    if not m:
        raise ValueError(
            "COMMIT pin not found in %s; pin the verified upstream "
            "commit before generating the SBOM" % script_rel)
    return m.group(1)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def entries_component():
    """Shipped Psiphon bootstrap entries, from the independent
    provenance pin only (tools/psiphon-entries.provenance.json).
    Fail closed: a missing/invalid provenance or an asset that
    does not match its size/SHA-256 pin is an error, never a
    silently shorter SBOM (check-psiphon-entries.py requires
    the origin and license to be present in sbom.json)."""
    prov = json.loads(_read("tools/psiphon-entries.provenance.json"))
    asset_rel = prov.get("assetPath") or ""
    if asset_rel != "app/src/main/assets/psiphon/server-entries.txt":
        raise ValueError("psiphon entries provenance assetPath invalid")
    asset = os.path.join(ROOT, asset_rel)
    if not os.path.isfile(asset) or os.path.getsize(asset) <= 0:
        raise ValueError("missing SBOM component %s" % asset)
    if os.path.getsize(asset) != prov.get("size"):
        raise ValueError("psiphon entries size != provenance pin")
    if sha256(asset) != prov.get("sha256"):
        raise ValueError("psiphon entries sha256 != provenance pin")
    origin = prov.get("origin") or ""
    license_ = prov.get("license") or ""
    revision = prov.get("sourceRevision") or ""
    if not origin or not license_ or not revision:
        raise ValueError("psiphon entries provenance incomplete")
    return {
        "type": "data",
        "name": "Psiphon public bootstrap server entries",
        "version": revision.split()[0],
        "description": "Signed Psiphon bootstrap server entries "
                       "shipped as %s; origin %s"
                       % (asset_rel, origin),
        "licenses": [{"license": {"name": license_}}],
        "properties": [{"name": "icyng:file", "value": asset_rel},
                       {"name": "icyng:size",
                        "value": str(prov["size"])},
                       {"name": "icyng:evidence", "value": "file"}],
        "hashes": [{"alg": "SHA-256", "content": prov["sha256"]}],
    }


def gradle_pins():
    """jniPins + archivePins from app/build.gradle (one table
    every native gate enforces; identical to fetch-cores)."""
    gradle = _read("app/build.gradle")
    jni = {}
    for abi, fname, digest in re.findall(
            r"'(arm64-v8a|armeabi-v7a|x86_64|x86)/(lib[\w.-]+\.so)'\s*:\s*'([0-9a-f]{64})'",
            gradle):
        jni[(abi, fname)] = digest
    archive = dict(re.findall(
        r"'(libs/[\w.-]+\.(?:aar|jar))'\s*:\s*'([0-9a-f]{64})'",
        gradle))
    if len(jni) < 12 or len(archive) != 3:
        raise ValueError(
            "pin tables incomplete: jni=%d archive=%d" % (len(jni), len(archive)))
    return jni, archive


def main_pins(out_path):
    try:
        kotlin = kotlin_version()
        psiphon_commit = pinned_commit("tools/build-psiphon-16kb.sh")
        jni, archive = gradle_pins()
        entries = entries_component()
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    by_file = {fname: (name, version, lic)
               for fname, name, version, lic in COMPONENTS}
    components = []
    for (abi, fname), digest in sorted(jni.items()):
        name, version, lic = by_file[fname]
        props = [{"name": "icyng:abi", "value": abi},
                 {"name": "icyng:file", "value": fname},
                 {"name": "icyng:evidence", "value": "pin"}]
        if fname == "libpsiphon.so":
            props.append({"name": "icyng:source-commit",
                          "value": psiphon_commit})
        components.append({
            "type": "library", "name": name,
            "version": version if version is not None else psiphon_commit,
            "licenses": ([{"license": {"name": "NOASSERTION"}}]
                         if lic == "NOASSERTION"
                         else [{"license": {"id": lic}}]),
            "properties": props,
            "hashes": [{"alg": "SHA-256", "content": digest}],
        })
    archive_meta = {
        "libs/libv2ray.aar": ("AndroidLibXrayLite / Xray-core", "26.12.30", "LGPL-3.0-only AND MPL-2.0"),
        "libs/hev-socks5-tunnel.aar": ("hev-socks5-tunnel", "2.21.0", "MIT"),
        "libs/zxing-core.jar": ("ZXing core", "3.6.0", "Apache-2.0"),
    }
    for rel, digest in sorted(archive.items()):
        name, version, lic = archive_meta[rel]
        props = [{"name": "icyng:file", "value": "app/" + rel},
                 {"name": "icyng:evidence", "value": "pin"}]
        path = os.path.join(ROOT, "app", rel)
        if os.path.isfile(path):
            if sha256(path) != digest:
                print(f"error: {rel} on disk != pin", file=sys.stderr)
                return 1
            props[-1] = {"name": "icyng:evidence", "value": "file"}
            props.append({"name": "icyng:size",
                          "value": str(os.path.getsize(path))})
        components.append({
            "type": "library", "name": name, "version": version,
            "licenses": ([{"expression": lic}] if " AND " in lic
                         else [{"license": {"id": lic}}]),
            "properties": props,
            "hashes": [{"alg": "SHA-256", "content": digest}],
        })
    for rel, name in [
            ("app/src/main/res/font/vazirmatn_regular.ttf", "Vazirmatn Regular"),
            ("app/src/main/res/font/vazirmatn_bold.ttf", "Vazirmatn Bold")]:
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            print(f"error: missing SBOM component {path}", file=sys.stderr)
            return 1
        components.append({
            "type": "library", "name": name, "version": "bundled",
            "licenses": [{"license": {"id": "OFL-1.1"}}],
            "properties": [{"name": "icyng:file", "value": rel},
                           {"name": "icyng:size",
                            "value": str(os.path.getsize(path))},
                           {"name": "icyng:evidence", "value": "file"}],
            "hashes": [{"alg": "SHA-256", "content": sha256(path)}],
        })
    components.append({
        "type": "library", "name": "Kotlin standard library",
        "version": kotlin,
        "licenses": [{"license": {"id": "Apache-2.0"}}],
        "properties": [{"name": "icyng:file",
                        "value": "kotlin-stdlib (dexed, not a file)"},
                       {"name": "icyng:evidence", "value": "pin"}],
    })
    components.append(entries)
    version = "unknown"
    for line in _read("app/build.gradle").splitlines():
        if "versionName" in line:
            version = line.split("'")[1]
            break
    sbom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "metadata": {
            "component": {"type": "application", "name": "IcyNG",
                          "version": version},
            "tools": [{"name": "tools/generate-sbom.py --pins"}],
            "properties": [{
                "name": "icyng:sbom-basis",
                "value": "source-tree pins (app/build.gradle "
                         "jniPins/archivePins); binaries not in "
                         "the source tree, sizes not invented; "
                         "regenerate without --pins per build"}],
        },
        "components": components,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"SBOM {out_path} components={len(components)} basis=pins")
    return 0


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "sbom.json")
    try:
        kotlin = kotlin_version()
        psiphon_commit = pinned_commit("tools/build-psiphon-16kb.sh")
        entries = entries_component()
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    extra_props = {
        "libpsiphon.so": [
            ("icyng:source-commit", psiphon_commit),
            ("icyng:build",
             "self-built relink, -Wl,-z,max-page-size=16384"),
        ],
    }
    components = []
    jni = os.path.join(ROOT, "app/src/main/jniLibs")
    # Fail closed (v3.01): a missing expected binary is an error,
    # never a silently shorter SBOM. x86 has no Aether/Psiphon
    # upstream build (documented exception, as in build-manual.sh)
    # and sing-box was removed in vc32700, so x86 expects no
    # jniLibs component (libgojni ships inside the AAR component).
    # Canonical set, identical to fetch-cores/build-manual/
    # check-native/check-apk/Gradle: required jniLibs below plus
    # Root/Tor removed: no tor/lyrebird/root-helper component.
    expected = {
        "arm64-v8a": ["libaether.so", "libpsiphon.so", "libhysteria1.so", "libicybindshim.so"],
        "armeabi-v7a": ["libaether.so", "libpsiphon.so", "libhysteria1.so", "libicybindshim.so"],
        "x86_64": ["libaether.so", "libpsiphon.so", "libhysteria1.so", "libicybindshim.so"],
        "x86": [],
    }
    for abi in sorted(expected):
        for fname, name, version, license_id in COMPONENTS:
            if fname not in expected[abi]:
                continue
            p = os.path.join(jni, abi, fname)
            if not os.path.isfile(p) or os.path.getsize(p) == 0:
                if fname in OPTIONAL:
                    continue
                print(f"error: missing SBOM component {p}", file=sys.stderr)
                return 1
            components.append({
                "type": "library",
                "name": name,
                "version": version if version is not None else psiphon_commit,
                "licenses": ([{"license": {"name": "NOASSERTION"}}]
                             if license_id == "NOASSERTION"
                             else [{"license": {"id": license_id}}]),
                "properties": [
                    {"name": "icyng:abi", "value": abi},
                    {"name": "icyng:file", "value": fname},
                    {"name": "icyng:size", "value": str(os.path.getsize(p))},
                ] + [{"name": k, "value": v}
                     for k, v in extra_props.get(fname, [])],
                "hashes": [{"alg": "SHA-256", "content": sha256(p)}],
            })
    for rel, name, version, license_id in [
        ("app/libs/libv2ray.aar", "AndroidLibXrayLite / Xray-core", "26.12.30", "LGPL-3.0-only AND MPL-2.0"),
        ("app/libs/zxing-core.jar", "ZXing core", "3.6.0", "Apache-2.0"),
        ("app/libs/hev-socks5-tunnel.aar", "hev-socks5-tunnel", "2.21.0", "MIT"),
        ("app/src/main/res/font/vazirmatn_regular.ttf", "Vazirmatn Regular", "bundled", "OFL-1.1"),
        ("app/src/main/res/font/vazirmatn_bold.ttf", "Vazirmatn Bold", "bundled", "OFL-1.1"),
    ]:
        p = os.path.join(ROOT, rel)
        if not os.path.isfile(p) or os.path.getsize(p) == 0:
            print(f"error: missing SBOM component {p}", file=sys.stderr)
            return 1
        if True:
            components.append({
                "type": "library",
                "name": name,
                "version": version,
                "licenses": ([{"expression": license_id}]
                             if " AND " in license_id
                             else [{"license": {"id": license_id}}]),
                "properties": [
                    {"name": "icyng:file", "value": rel},
                    {"name": "icyng:size", "value": str(os.path.getsize(p))},
                ],
                "hashes": [{"alg": "SHA-256", "content": sha256(p)}],
            })
    components.append({
        "type": "library",
        "name": "Kotlin standard library",
        "version": kotlin,
        "licenses": [{"license": {"id": "Apache-2.0"}}],
        "properties": [{"name": "icyng:file",
                        "value": "kotlin-stdlib (dexed, not a file)"}],
    })
    components.append(entries)
    version = "unknown"
    try:
        with open(os.path.join(ROOT, "app/build.gradle"),
                  encoding="utf-8") as f:
            for line in f:
                if "versionName" in line:
                    version = line.split("'")[1]
                    break
    except OSError:
        pass
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {"type": "application", "name": "IcyNG",
                          "version": version},
            "tools": [{"name": "tools/generate-sbom.py"}],
        },
        "components": components,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"SBOM {out_path} components={len(components)}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--pins":
        out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "sbom.json")
        sys.exit(main_pins(out))
    sys.exit(main())
