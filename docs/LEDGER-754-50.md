# IcyNG ledger 820+50 (versionName 3.04, historical versionCode 30800 basis; current per-item ledger: docs/LEDGER-820-50-PERITEM.md)

Ali: incomplete 3.04 is rejected; incomplete delivery is
forbidden. This build keeps versionName 3.04 with
versionCode 30800 for upgrade, and is NOT deliverable as
complete while any ledger item lacks same-build phone
proof. Internal QA candidate only: unpublished, not
final/stable/defect-free, not phone-proven. No GitHub/Play. AAB only if
bundletool/Gradle path actually runs; otherwise stated open.
This VM has no phone/adb/emulator, so no item closes here.

## Count merge, no double counting
- Ali direct 2026-12-30 13:03: audits reached 754 open
  + 50 phone items.
- Fresh batches after that total: 41 (9eb157ce,
  data/subscription/UI/QR/widget/engine/security)
  + 25/1P1 (521396f3, CA/MITM).
- ali pc 37f4356c + windows audit: merged ledger is
  754 + 41 + 25 = 820 open + 50 phone. The 41/25 are
  additive to 754, not recounts of it; the 50 phone items
  are counted once. QA306 stays 179 open / 77 partial /
  50 phone / 0 passed on its own basis and is not added
  into 820 again.
- Earlier basis inside 754: 286 open + 50 phone aggregate,
  fresh batches 22/10(6P0)/77/7/47/45/35/34/36/44/52/34/32
  and P0 data/QR/theme batches. Per-item closure requires
  same-build real-phone evidence; local JVM/hash/static
  checks close 0 items.

## Status separation (3.04/vc30800)
- Closed with same-build phone proof: 0.
- Addressed in code, phone proof pending (this chunk):
  P0 degraded recovery promotion from healthy plain/backup
  copy with corrupt-blob preservation; synchronous mirrored
  theme/language commit (main + snapshot + import paths);
  dynamic color no longer masks a chosen non-blue theme;
  AMOLED black in both appearances; QR entry/result/camera
  guards; MITM real CA status gate, cert-pair .bak recovery,
  install confirmation only from install result, fsync on
  cert/key write; MANIFEST.sha256 regenerated over the
  exact delivered source tree (windows: 45/287 wrong in
  v3.04, source/evidence hashes were not in evidence).
- Addressed in v3.04 code, still phone-pending: degraded
  read-only/persistent, emoji-flag MiniJson, QR gallery,
  WG inner display, scan cancel, language collapsible,
  widget small/no flag-name-title, notification English/
  hysteresis, SOCKS/inbound hardening.
- Still open: the rest of 820, all 50 phone items, QA306
  179/77/50/0, 8P1+, 16KB libsingbox/libpsiphon,
  unauthenticated upstream SOCKS, Hev, extractNativeLibs,
  AAB, Mihomo reference/source need, publication.
- Phone upgrade proof required: populated upgrade with
  before/after counts, multi-cycle, overnight, clear-cache,
  crash, QR entry, theme change, Psiphon/Serverless/WG.
- Later batches: 41 fresh (9eb157ce data/subscription/UI/QR/
  widget/engine/security) + 25 fresh/1P1 (521396f3 CA/MITM).
  If additive to 754, total is 820 open + 50 phone; ledger
  updated, none closed without same-build phone proof.

## QA v3.04 note (2026-12-30)
- qa-fixed2 (2c4f6bf8) + qa-fixed3 (d713a8bd) basis was NOT in
  the shipped v3.04 source; QA merged it source-only above.
- Batch arithmetic above sums to 761, not 754, and four P0
  batches are uncounted: 754 is reported, not derived.
  820+50 is conditional on additivity. Recount on one basis
  still required. Closed with phone proof: still 0.

## Mihomo evaluation (reference-only, not added)
Official MetaCubeX sources: core is GPL-3.0 (Alpha/Meta
branches; default main is an MIT Python library), latest
seen v1.19.36, Naive outbound newly added there. Android
release naming exists but exact per-ABI size/SHA and 16KB
ELF alignment were not verified; VpnService TUN fd handoff
for the raw release binary is not documented (official
Android client uses a patched android-real branch).
Protocol overlap with Xray+sing-box is near-total; no
MASQUE/Psiphon/Serverless/MITM coverage found, so it does
not close the main defects, while adding tens of MB per
ABI on a 112MB arm64 native base plus YAML translation and
TUN/DNS regression risk. Decision: reference-only for
URLTest/fake-IP/per-package/API patterns; no new core,
no Psiphon/Serverless/WG/MITM regression risk taken.

## Phone gate
Populated upgrade before/after counts, multi-cycle,
overnight, clear-cache, crash, QR entry/gallery, theme
change visible, degraded recovery, Psiphon country,
Serverless, WG scan/inner, MITM CA install/connect,
notification, widget, UDP, speed. Until then candidate.

## QA vc30600 note (2026-12-30)
- qa-fixed v3.04 basis (bcd6b520) was NOT in shipped vc30600
  (CHUNK admits peer sources not applied); QA merged it
  three-way source-only. Ledger stays 820+50, QA306
  179/77/50/0, closed with phone proof: still 0.

## Reconciliation note (2026-12-30, v3.04/30400)
- This tree merges, source-only, the unique fixes of four
  QA lines (qa-fixed3 d713a8bd 40 FIX items, qa-fixed v3.03
  dbdc3ee6, qa-fixed304 bcd6b520 5 P0, qa-fixed vc30600
  46c47023 CA/MITM/backup) into the first v3.04 delivery
  plus third-audit fixes (agents A/B). Guard tests of all
  lines are present; no test was deleted.
- Status of every merged/third-audit fix: addressed in
  code, phone proof pending. Closed with same-build phone
  proof: 0 of 820 and 0 of 50. QA306 stays 179 open /
  77 partial / 50 phone / 0 pass.
- Count arithmetic is unchanged and still not derived:
  820+50 = 754+41+25, while the 754 batch categories sum
  to 761; a recount on one basis is still required.
- Known open in code: SingBox .srs rule-sets absent
  (domain-suffix fallback), dnsInsideTunnel forced true at
  runtime while the editor field is saved, owner SNI/ECH
  field-removal vs field-persistence conflict, Hev TUN
  absent, 16KB libpsiphon/libsingbox alignment,
  unauthenticated upstream Aether SOCKS, Naive, unified
  official build above 30600 with fixed-signer APK/AAB
  and same-hash evidence. Not release-ready.
