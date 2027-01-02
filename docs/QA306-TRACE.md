# QA306 / 286+50 traceability (aggregate, honest)

This file does not invent per-item IDs. The 306 criteria and the
report package live outside this source zip; what can be traced
inside the package is the aggregate arithmetic and where each
class of evidence is produced for the current build.

## Arithmetic (must hold every chunk)

- QA306: 179 open + 77 partial + 50 needing a real phone
  + 0 passed = 306 criteria.
- Non-phone QA306 subtotal: 179 + 77 = 256 (open + partial).
  It is not 286; do not equate the two numbers.
- Aggregate scope: 286 unique open items (deduplicated across
  the report package) + 50 needing phone tests = 336 items.
- All 8 P1 remain open. Nothing is passed without same-build
  evidence and, where required, real-phone proof.

## Where evidence is produced (current build v3.04 / vc32900; previous vc32800)

| Class | Evidence in package |
|---|---|
| JVM behaviour | `artifacts/evidence-v304/` jvm cycle logs (explicit PASS count, FAIL=0) when the build chunk produces them |
| Local protocol traffic | `artifacts/evidence-v304/` protocol log when produced |
| Build identity | `artifacts/evidence-v304/` apk hashes/badging/certs when produced |
| Native / 16KB | `artifacts/evidence-v304/` native-alignment (OPEN: libpsiphon only 0x1000 on arm64-v8a/x86_64, expected bad=2 derived from earlier bad=4 across libpsiphon+libsingbox; sing-box removed in vc32700, not re-measured source-only, not fixed) |
| Source integrity | `MANIFEST.sha256` in this package (regenerated per build; native .so and the manifest itself excluded, app/libs AAR/JAR included) |
| Components | `sbom.json` (fail-closed generator `tools/generate-sbom.py`) |
| Chunk summary | chunk report beside the APKs when produced |

## Still open (not closed by v3.04)

vc32700 removals retest (removed-protocol clean drop,
standalone-Psiphon migration to Aether Psiphon-only, no
`libsingbox.so` in the packaged APK, x86 = libgojni only),
data upgrade preservation on a real phone, QR camera/gallery,
language layout, Serverless/MITM all profiles, Psiphon countries,
WG-over-MASQUE scan, notification, ping, widget, speed,
286+50=336, Hev (no binary; core TUN), 16KB, Aether upstream SOCKS
auth, extractNativeLibs, QA306 179/77/50/0, 8 P1.
F12/QR reported closed in code by ali pc QA of v3.00 (76e8e0d7);
phone retest still required. Internal, unpublished, not final,
not proven on a real phone; GitHub/Google Play not done; AAB not
built (no bundletool in this VM), not faked.
