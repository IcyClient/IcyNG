#!/usr/bin/env python3
"""Fail-closed gate for the shipped Psiphon server entries.

The independent pin is tools/psiphon-entries.provenance.json
(assetPath, size, sha256, origin, license, sourceRevision),
recorded from an authorized, provable origin. It is never
generated from the asset in the tree: changing the asset
without a reviewed provenance change fails here. No fake
shipped-list value and no copied reference list is accepted.
"""
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def fail(code):
    print(code, file=sys.stderr)
    return 1


def main():
    prov_path = os.path.join(
        ROOT, "tools", "psiphon-entries.provenance.json")
    if not os.path.isfile(prov_path):
        return fail("psiphon-server-entries-missing")
    try:
        with open(prov_path, encoding="utf-8") as f:
            prov = json.load(f)
    except (OSError, ValueError):
        return fail("psiphon-server-entries-missing")
    asset_rel = prov.get("assetPath") or ""
    if asset_rel != "app/src/main/assets/psiphon/server-entries.txt":
        return fail("psiphon-server-entries-missing")
    asset = os.path.join(ROOT, asset_rel)
    if not os.path.isfile(asset) or os.path.getsize(asset) <= 0:
        return fail("psiphon-server-entries-missing")
    if os.path.getsize(asset) != prov.get("size"):
        return fail("psiphon-server-entries-size-mismatch")
    h = hashlib.sha256()
    with open(asset, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != prov.get("sha256"):
        return fail("psiphon-server-entries-hash-mismatch")
    origin = prov.get("origin") or ""
    license_ = prov.get("license") or ""
    if not origin or not prov.get("sourceRevision"):
        return fail("psiphon-server-entries-origin-mismatch")
    if not license_:
        return fail("psiphon-server-entries-license-mismatch")
    for rel, code in (("NOTICES.md", "origin"),
                      ("sbom.json", "license")):
        try:
            with open(os.path.join(ROOT, rel),
                      encoding="utf-8") as f:
                text = f.read()
        except OSError:
            text = ""
        if origin not in text:
            return fail(
                "psiphon-server-entries-origin-mismatch")
        if license_ not in text:
            return fail(
                "psiphon-server-entries-license-mismatch")
    print("psiphon-server-entries OK size=%d sha256=%s"
          % (prov["size"], prov["sha256"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
