# Native parity blockers — vc32800 (2026-12-31, lags pass)

> Historical vc32800 snapshot. Current tree is vc32900; blockers
> below were not re-verified for vc32900. Current state:
> docs/CHUNK-VC32900-LAGGING-GAPS.md.

- Hev TUN: implemented, pinned hev-socks5-tunnel 2.21.0 AAR
  (see CHUNK-VC32800-PATTNG-ADDITIONS.md). Phone proof open.
- Tor/lyrebird: implemented as a child-process engine profile
  (`tor://`, badge Tor/Tor+<transport>, manual editor, gateway
  + buildSocksHop). Tor 0.4.9.18 from Guardian Project
  tor-android 0.4.9.18.1 pinned AAR in fetch-cores
  (SHA-256 85083f2e...), lyrebird 0.10.2 self-built from pinned
  official Tor Project source (tools/build-lyrebird.sh, 16KB
  gate). No x86 Tor upstream. Aether-profile `tor_pt` stays
  fail-closed (Aether tor-feature wiring unverified; named
  error, never silent). Phone proof open.
- Separate v2fly: NOT added, with evidence. PattNG P88 root
  tree has exactly 3 submodules (AndroidLibXrayLite, aether,
  hev-socks5-tunnel); no separate v2fly core is bundled there,
  Xray covers the protocol surface, and a gomobile v2fly AAR
  would collide with the Xray AAR (duplicate libgojni/go.*).
  v2fly remains a geo data source only.
- Root mode: gated, no root execution; prior no-Root
  decision, needs Ali's fresh decision.
- ZXing: 3.6.0 official Maven jar pinned in tree/fetch-cores
  (SHA-256 79f35edd...), equal to PattNG 3.6.0.
- SDK (item 12): compileSdk 37.1 / targetSdk 37 / minSdk 29,
  10 permissions incl. QUERY_ALL_PACKAGES; toolchain AGP
  9.5.3 / Gradle 9.9.4 / Kotlin 2.5.0 / JDK 17 (PattNG
  parity; official minimum for API 37.1 is AGP 9.3.1 /
  Gradle 9.5.0). minSdk 29 drops Android 7-9. Build-lane
  verification (wrapper distributionSha256Sum pin, AGP 9
  built-in-Kotlin migration off the temporary opt-out,
  platform android-37.1) is still required; no compile is
  claimed here.
- 16KB: libaether/libtor/libhev 64-bit p_align=0x4000
  measured. Tarball libpsiphon (and Aether-bundled lyrebird)
  measured p_align=0x1000, not 16KB-congruent, on
  arm64+x86_64; raising p_align alone is invalid and is not
  done. Fix implemented: tools/build-psiphon-16kb.sh and
  tools/build-lyrebird.sh relink pinned official sources
  with -Wl,-z,max-page-size=16384 (Go 1.26 + NDK r26d),
  fetch-cores prefers the aligned psiphon build and gates
  every staged 64-bit library fail-closed. Closure needs
  the aligned builds measured on the integrated tree plus
  real 16KB phone proof. Phone 0/870, ledger 820+50,
  QA306 open.
- Languages bqi/ps/vi/az/bn: not shipped incomplete; the 16
  complete languages stay identical-key (913 keys in the current
  vc32900 tree). Adding a language needs a complete translation
  + tests.
