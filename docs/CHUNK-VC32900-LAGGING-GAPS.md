# vc32900 — lagging gaps from the vc32800 vs PattNG comparison (2026-12-31)

Basis: vc32800 source `4b88f893…` (3,498,913 bytes, 676 files).
Internal versionCode 32900 in source only; no version/APK
presented. Five removals do not return: sing-box,
TUIC/Naive/AnyTLS/ShadowTLS, standalone Psiphon, Clash YAML,
FLAG_SECURE. Ten IcyNG additions kept. No PattNG code/UI/
data/keys copied. Inputs integrated after review (not blind-applied):
main comparison `08d42a23…` (94,570 bytes, 684 lines) and
ali pc QA patch `4956ad07…` (64,238 bytes), both re-hashed
exact. ag fz patch `00da7158…` (213,823 bytes) + report
`f4491535…` (20,962 bytes) integrated after review;
th floor report `c5617b62…` (11,670 bytes) + patch integrated after review; Ali android share had not arrived.

## Fixed in this tree

- th floor share integrated selectively: RootExec safe
  root path (fixed argv probe, validated script, helper
  `libhevsockstun.so` missing = NR:root-helper-missing
  fail-closed, no silent VPN fallback), Hysteria v1 full
  parse/round-trip with explicit unsupported connect,
  independent multi-member proxychain + v2rayn 102/2,
  Browser Dialer gate, Aether keys sheet, drag reorder,
  policygroup pool, user-asset SHA-256, gateway UDP
  loopback pin. Duplicate shortcut/logcat implementations
  rejected in favour of the ali pc ones already integrated.

- ali pc QA share integrated selectively: 4 launcher
  shortcuts (start/stop/switch/scanner, strings 885 -> 892
  keys x16 with Tor keys), explicit raw logcat of the app's own process
  (bounded, share/copy default stays sanitized), update
  dialog opens the release page never an asset URL
  (openUpdateDownload/update_download gone; Updater.download
  remains for geo/asset only), gool PattNG meaning at the
  link/editor boundary with internal stored names unchanged,
  Bypass-LAN TUN route exclusion (public complement verified;
  240.0.0.0/4 corrected to 224.0.0.0/3). REJECTED: IPv6
  switch removing TUN v6 routes (silent leak for existing
  ipv6-off users) — leak guard kept, see
  docs/CHUNK-VC32800-QA-LAGGING.md.
- SUPPORTS_ALWAYS_ON declared on the VPN service
  (main-comparison package gap).

- Update docs vs behavior: the tree is check-and-notify only
  (item 11, no in-app download/install, no
  REQUEST_INSTALL_PACKAGES). UPDATE-SPEC, PLAY-RELEASE,
  DEPENDENCIES, INSTALL-CHECK, PRIVACY, RELEASE-SIGNING and
  the parity-doc Update row were corrected to notify-only in
  this tree; README (en/fa) and the FEATURE-MATRIX Update row
  still claimed in-app download/install and were corrected in
  the vc32900 fix collection (part C, H4). Keeper
  Vc329LaggingGapsGuardTest pins manifest + docs + Updater.
- Dead fixed Aether listen-port setting removed from the UI:
  the service forces a fresh random loopback upstream port
  behind the authenticated gateway, so the row either did
  nothing or would have weakened the SOCKS boundary. The
  settings card now explains the random-port/gateway design;
  stored legacy `aetherListenPort` values are ignored and
  never backed up (unchanged).
- Root/Tor display honesty: Root IS wired in the service
  (helper check -> su probe -> explicit NR, no silent VPN
  fallback); it stays fail-closed until the pinned standalone
  helper `libhevsockstun.so` is packaged (external dependency,
  required by every native gate: fetch, Gradle
  verifyNativeLibs, check-native, check-apk, build-manual).
  Tor PT inside Aether does not run yet (lyrebird is pinned
  for the standalone tor:// profile, Aether tor_pt wiring
  unproven); connect still fails closed with named errors,
  never a silent fallback or silent connect without the
  transport.
- 16KB measurement at fetch: fetch-cores.sh gates every staged
  64-bit library (jniLibs and AAR entries) itself, installs
  atomically with rollback, then runs tools/check-native.py
  on the installed tree and rolls back on failure; the
  build-manual release gate still blocks release builds.
- Current-version docs advanced to vc32900 where re-verified
  (FEATURE-MATRIX, QA-REPORT current status, INSTALL-CHECK,
  QA306 status/trace, UPDATE-SPEC, DEPENDENCIES, README
  internal candidate); the parity docs are labelled
  historical vc32800 snapshots (part C, M13).

## Blocked, exact blocker (not claimed fixed)

- Root execution: wired (helper gate before su probe + iptables
  setup/teardown in IcyVpnService/RootExec); blocked only on
  the pinned standalone helper artifact `libhevsockstun.so`
  (external binary dependency). Until it is packaged every
  root connect fails closed NR:root-helper-missing and the
  toggle refuses to enable.
- Tor: standalone `tor://` profile + TorEngine (official
  Guardian Project tor-android 0.4.9.18.1 pin) integrated
  from ag fz; lyrebird 0.10.2 build script pinned, binary
  not built here (Go/NDK), bridges user-supplied only, no
  bundled bridges. Aether tor_pt still fail-closed
  (AETHER_TOR_FEATURE_UNVERIFIED). Phone unproven.
- SDK item 12: compileSdk 37.1 / targetSdk 37 / minSdk 29
  + QUERY_ALL_PACKAGES + AGP 9.5.3/Kotlin 2.5.0/Gradle
  9.9.4 integrated from ag fz (minSdk 29 drops Android
  7-9; Play declaration form needed). Gradle wrapper hash
  pin for 9.9.4 is present
  (distributionSha256Sum b2e94884..., see the Ali android
  share below; provenance date/verifier still to record);
  local compile proof uses the available android.jar/aapt2.
- 16KB alignment: expected bad=2, libpsiphon only
  (arm64-v8a + x86_64), derived from the earlier bad=4;
  needs an upstream 16KB-aligned libpsiphon relink
  (-Wl,-z,max-page-size=16384). Not re-measured end-to-end
  here (no fetched native libs in this source tree);
  fetch now measures it and release builds stay blocked.
- Upstream engine SOCKS listener: the Aether/Psiphon binary
  offers no auth flag, so its random loopback listener
  remains unauthenticated behind the authenticated gateway
  (mitigation: fresh random port each session, loopback
  only, no fixed port, legitimate clients only via the
  gateway). Closing it needs an upstream auth/bind option.
- P88 item-by-item parity: the P88 feature list is not in
  the workspace; evidenced gaps only were closed, P88-
  specific features remain unverified and were not guessed.
- Roadmap discrepancy, transparent, no silent substitution:
  48,898 bytes `381cd7c0…` (main route) vs 48,911 bytes
  `9a3fdfb7…` (direct Ali android). Basis clarification
  still needed.
- All-parts discrepancy, transparent, no silent
  substitution: 37,016 bytes `be80e574…` vs 36,999 bytes
  `dc6944b9…` (17-byte difference). Basis clarification
  still needed.

## Still open

Phone 0/870, ledger 820+50 and QA306 open, no official APK
or real-phone evidence; no connection/scan/ping/QR/theme/
language/upgrade is claimed phone-proven. Not final/stable/
published. Windows stopped and separate.

## Ali android package-parity share (integrated reviewed, not blind)
- Patch `92b64893…` (71,344 B) + report `832c913e…` (6,155 B)
  re-hashed exact; changed-files `9d895102…` NOT received here,
  not claimed/used.
- Taken: Gradle 9.9.4 distributionSha256Sum pin
  `b2e94884…` (closes the TODO, no fake hash); per-app loaders
  list every installed app via `getInstalledApplications(0)`
  (QUERY_ALL_PACKAGES now real, not decorative) +
  ApiCompatGuardTest updated to that fact.
- Already integrated from ag fz/ali pc (duplicate, not re-applied):
  SDK 37.1/37/29, AGP 9.5.3/Gradle 9.9.4/Kotlin 2.5.0,
  QUERY_ALL_PACKAGES, SUPPORTS_ALWAYS_ON, four shortcuts.
- Rejected duplicate: ShortcutActivity (ali pc MainActivity
  shortcut handling already integrated: start/stop/switch/scanner
  with VPN-consent gate); their scan=QR vs ours scanner semantics
  kept as integrated. Strings already 892 superset of their 888.
- Keeper updates stated: Items1112GuardTest call-site
  `openUpdateReleasePage(rel)`, GradlePinGuardTest real pin.
