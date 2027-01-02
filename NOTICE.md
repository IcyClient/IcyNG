IcyNG
Copyright (C) 2026 Ali and IcyNG contributors

IcyNG's own code is free software licensed under the GNU General Public
License, version 3 (GPL-3.0). See the LICENSE file for the full text.

Third-party components bundled or used as libraries keep their own
licenses and copyrights; they are NOT relicensed under GPL-3.0:

- Xray-core (XTLS) — Mozilla Public License 2.0 (MPL-2.0)
  https://github.com/XTLS/Xray-core
- AndroidLibXrayLite (patterniha fork of 2dust) v26.12.30 — GNU Lesser
  General Public License v3 (LGPL-3.0), used unmodified as a replaceable
  library
  https://github.com/patterniha/AndroidLibXrayLite
- Aether v2.5.0 (CluvexStudio) — GNU Affero General Public License v3
  (AGPL-3.0), bundled unmodified as a child process
  https://github.com/CluvexStudio/Aether
- Psiphon tunnel core — GPL-3.0, bundled unmodified as shipped inside
  the Aether tarball
  https://github.com/Psiphon-Labs/psiphon-tunnel-core
- Tor 0.4.9.18 (tor-android 0.4.9.18.1, Guardian Project) —
  BSD-3-Clause, bundled unmodified as a child process
  https://github.com/guardianproject/tor-android
- lyrebird 0.10.2 (Tor pluggable transports) — BSD family,
  built from pinned official Tor Project source
  https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird
- Hysteria v1.3.5 (extra engine, hysteria:// v1) — MIT,
  built from pinned official source by
  tools/build-hysteria1.sh as libhysteria1.so
  https://github.com/apernet/hysteria
- hev-socks5-tunnel 2.21.0 (heiher) — MIT, official prebuilt
  Android AAR used unmodified (optional Hev TUN, vc32800)
  https://github.com/heiher/hev-socks5-tunnel
- Vazirmatn font — SIL Open Font License 1.1
  https://github.com/rastikerdar/vazirmatn
- geoip.dat / geosite.dat routing data as bundled in
  AndroidLibXrayLite (v2fly/XTLS community data; upstream MIT /
  CC-BY-SA-4.0)
  https://github.com/v2fly/geoip
  https://github.com/v2fly/domain-list-community

PattNG — GNU General Public License v3 (GPL-3.0). Xray
outbound/inbound/routing/DNS wiring behavior in XrayConfig.kt was
adapted from PattNG and integrated with IcyNG's security,
Serverless/MITM, hev TUN and feature-removal rules. No PattNG UI,
graphics, assets, keys, user data or Psiphon server list was copied.
Corresponding source is this tree under GPL-3.0.

Other feature inspiration (ideas only; no code, UI, layouts, assets or
texts copied) is credited in CREDITS.md: WhiteDNS suite (WhiteDNS; GPL-3.0/AGPL-3.0, WhiteDNS-Android
proprietary — ideas only), ZedSecure (CluvexStudio, AGPL-3.0),
ArasClient (ArasTey, GPL-3.0), Hiddify (GPL-3.0), and
SniMirage/Decoy222 (parsa222, MIT / MPL-2.0).
