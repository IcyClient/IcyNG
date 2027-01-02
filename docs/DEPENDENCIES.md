# Dependency inventory (IcyNG)

Reference structure was checked against reference clients on
2026-12-27 — structure/behaviour only. No code, layout or assets
were copied from them; IcyNG's own code is original and GPL-3.0.
Every capability below is either a pinned official core (hashes in
NOTICES.md; the two self-built cores, libpsiphon and lyrebird, are
relinked/built from pinned official source as noted in their rows)
or an original implementation.
Current build: v3.04 / vc32900 (sing-box removed in vc32700;
Tor/lyrebird + SDK/permissions parity in the vc32800 lags pass,
lagging-gap fixes in vc32900; see
docs/CHUNK-VC32900-LAGGING-GAPS.md).

## Reference components and the IcyNG equivalent

| Reference component | Role there | IcyNG |
|---|---|---|
| AndroidLibXrayLite (patterniha fork, submodule) | Xray core in-process: protocols, TUN, dialMode/finalMask, MASQUE/WARP | Same pinned core v26.12.30, unmodified `libv2ray.aar` (LGPL-3.0 wrapper / MPL-2.0 Xray-core), SHA-256 in NOTICES.md |
| hev-socks5-tunnel 2.21.0 (heiher, MIT) | TUN→SOCKS front-end (Hev TUN mode) | Bundled vc32800: official prebuilt Android AAR, pinned SHA-256 1bbdf035…, fetched by fetch-cores.sh; optional, default off (core TUN is the proven path) |
| Aether (CluvexStudio upstream) | MASQUE/WireGuard/gool/mim engine, Psiphon carrier, handshake-via, NAT64 | Pinned official Aether v2.5.0 (AGPL-3.0) unmodified as `libaether.so` child process. No extra carrier binary in any APK |
| psiphon-tunnel-core (CluvexStudio fork, GPL-3.0) | Psiphon carrier inside Aether | Self-built relink of pinned source commit 83aa73b9b982e7421e00117f5b0c5aceb5dda452 with `-Wl,-z,max-page-size=16384` (`tools/build-psiphon-16kb.sh`), shipped as `libpsiphon.so`; the Aether-tarball binary is p_align=0x1000/non-congruent and is not shipped. Official signed server list only, no copied lists; Psiphon inside Aether stays active per the owner's direct instruction (standalone Psiphon removed in vc32700); no copied keys/data |
| patterniha/Xray-core | Windows Xray core with the same dialMode/MASQUE additions | Android side uses the same additions via AndroidLibXrayLite above; Windows IcyN is stopped and separate |
| geoip.dat / geosite.dat (v2fly/XTLS data) | Routing geo data | As bundled in the pinned libv2ray.aar; updates SHA-256-verified |
| v2rayN / Avalonia / NuGet packages | Windows UI framework | Not applicable: IcyNG UI is original Android Kotlin (zero Java since v2.92), no Avalonia/NuGet |
| SNI-Spoofing / MITM-DomainFronting / Serverless-for-Iran (patterniha) | dialMode Decoy222/oob/ttl, custom MITM/Serverless configs | Behaviour implemented originally: dialMode applied via the core's sockopt, Custom full-config profiles import/run/edit, asset-files card for own certs |

## Other bundled components

| Component | Version | License | Role |
|---|---|---|---|
| ZXing core | 3.6.0 | Apache-2.0 | QR decoding in the built-in scanner, unmodified Maven artifact |
| Vazirmatn font | bundled Regular/Medium/Bold | SIL OFL 1.1 | fa/en typography |
| Tor (Guardian Project tor-android) | 0.4.9.18 / AAR 0.4.9.18.1 | BSD-3-Clause | Child-process engine profile, pinned AAR SHA-256 in NOTICES.md |
| lyrebird (Tor Project) | 0.10.2 (tag 0.10.2, pinned commit in tools/build-lyrebird.sh) | BSD-3-Clause | Pluggable transports, self-built from pinned official source |
| Android SDK platform/build-tools | 37.1 / 37.0.0 | Android SDK license | Build only, not shipped |

No telemetry/analytics SDK, no downloaded executable code.
Update is notify-only (item 11): no in-app APK download or
install, no REQUEST_INSTALL_PACKAGES; tapping the notification
opens the official release page in the browser. Engines run as child processes from the app's
native library directory; the app's own package is excluded from
the TUN so engine traffic never loops.
