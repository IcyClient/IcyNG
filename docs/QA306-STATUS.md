# QA306 status (inside package)

- Criteria: 306 total — 179 open / 77 partial / 50 needing a real
  phone / 0 passed. Nothing is passed without same-build evidence
  and, where required, real-phone proof.
- Aggregate scope: 286 + 50 = 336 items (286 unique open items
  from the report package + 50 needing phone tests). This 286 is
  NOT 179 + 77: 179 + 77 = 256 is only the non-phone QA306
  open+partial subtotal. All 8 P1 remain open. F12 and QR were
  reported closed in code by ali pc QA of v3.00 (76e8e0d7);
  phone retest is still required.
- This build (v3.04, versionCode 32900; previous build
  versionCode 32700) is internal, unpublished, source-only in
  this chunk (no APK built here), not final, and not proven on
  a real phone (no adb/emulator/KVM/phone in the build
  environment). GitHub/Google Play not done; AAB not built
  (no bundletool in this VM), not faked.
- vc32700 removals: sing-box engine/library, TUIC/Naive/AnyTLS/
  ShadowTLS, standalone Psiphon/`psiphon://` (Psiphon inside
  Aether stays), Clash YAML import and `FLAG_SECURE` removed;
  see `CHUNK-VC32700-REMOVALS.md`. `tools/proto12.py` (the
  sing-box traffic harness) was deleted with the engine; its
  results in older evidence do not describe this build.
- Raw evidence for the previous build shipped beside its APKs in
  the vc32600 evidence zip beside the APKs (raw JVM cycles,
  build logs, badging/zipalign, certs, native, apk/source/
  evidence hashes, sbom.json, ledger) and the chunk report
  `CHUNK-V304-VC32600-2026-12-31.md`; that evidence does not
  transfer to vc32800. MANIFEST.sha256 in this source package
  lists every file with its SHA-256 (regenerated per package).
- Languages: 16 languages (en fa ar ur ru es de fr tr it zh-CN zh-TW pt
  hi ja ko), bare values-zh absent, zh-CN simplified + zh-TW
  traditional both shipped, phone-default language with manual
  choice preserved. Widget: no config name, no flag, and (v3.01)
  no title view at all in any of the 4 layouts (flag fully removed
  per owner decision, v3.02).
- Open: 16KB alignment libpsiphon p_align=0x1000 and not
  16KB-congruent on arm64-v8a/x86_64 (measured 2026-12-31 on
  pinned Aether v2.5.0 tarballs; libaether is 0x4000).
  Fix route implemented: tools/build-psiphon-16kb.sh relinks
  pinned official source with -z max-page-size=16384,
  fetch-cores prefers it and gates alignment fail-closed.
  Closure still needs the aligned build measured on the
  integrated tree + real 16KB phone proof; not closed yet),
  Aether upstream SOCKS without auth (random session port is
  mitigation only; Xray loopback SOCKS is authenticated),
  Hev TUN added in vc32800 (pinned hev-socks5-tunnel 2.21.0
  AAR, default off, phone proof open; see
  CHUNK-VC32800-PATTNG-ADDITIONS.md),
  extractNativeLibs=true + legacy packaging (native executables
  must be extracted to nativeLibraryDir to run; W^X),
  endpoint scan gate follows the relayed reference log: connecting
  never scans, pinned endpoint preserved, no endpoint = explicit
  manual-scan error, manual scan first ok candidate selected
  with --no-quick-reconnect, no lowest-RTT ranking; Aether
  pinned official v2.5.0,
  Psiphon inside Aether stays active per the owner's direct
  instruction (libpsiphon present inside Aether; standalone
  Psiphon removed in vc32700).
- Mihomo is not bundled; the documented decision and reasons
  are in docs/ENGINES.md.
