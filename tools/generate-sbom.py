#!/usr/bin/env python3
"""Generate a CycloneDX-style SBOM + binary manifest for IcyNG.

Lists every bundled binary (native cores per ABI, libv2ray.aar,
zxing) with size and SHA-256 computed from the actual files, plus
the pinned upstream versions/licenses from NOTICES.md. Run per
build; output is evidence, not a claim of reproducibility.

Usage: tools/generate-sbom.py [output.json]
"""
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

COMPONENTS = [
    ("libaether.so", "Aether", "2.5.0", "AGPL-3.0"),
    ("libpsiphon.so", "psiphon-tunnel-core (via Aether)", "bundled", "GPL-3.0"),
    ("libsingbox.so", "sing-box", "1.14.11", "GPL-3.0"),
]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "sbom.json")
    components = []
    jni = os.path.join(ROOT, "app/src/main/jniLibs")
    for abi in sorted(os.listdir(jni)) if os.path.isdir(jni) else []:
        for fname, name, version, license_id in COMPONENTS:
            p = os.path.join(jni, abi, fname)
            if not os.path.isfile(p):
                continue
            components.append({
                "type": "library",
                "name": name,
                "version": version,
                "licenses": [{"license": {"id": license_id}}],
                "properties": [
                    {"name": "icyng:abi", "value": abi},
                    {"name": "icyng:file", "value": fname},
                    {"name": "icyng:size", "value": str(os.path.getsize(p))},
                ],
                "hashes": [{"alg": "SHA-256", "content": sha256(p)}],
            })
    for rel, name, version, license_id in [
        ("app/libs/libv2ray.aar", "AndroidLibXrayLite / Xray-core", "26.12.27", "LGPL-3.0/MPL-2.0"),
        ("app/libs/zxing-core.jar", "ZXing core", "3.5.3", "Apache-2.0"),
    ]:
        p = os.path.join(ROOT, rel)
        if os.path.isfile(p):
            components.append({
                "type": "library",
                "name": name,
                "version": version,
                "licenses": [{"license": {"id": license_id}}],
                "properties": [
                    {"name": "icyng:file", "value": rel},
                    {"name": "icyng:size", "value": str(os.path.getsize(p))},
                ],
                "hashes": [{"alg": "SHA-256", "content": sha256(p)}],
            })
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {"type": "application", "name": "IcyNG"},
            "tools": [{"name": "tools/generate-sbom.py"}],
        },
        "components": components,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"SBOM {out_path} components={len(components)}")


if __name__ == "__main__":
    main()
