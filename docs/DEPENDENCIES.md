# Dependency inventory (IcyNG)

Reference structure was checked against the reference project (09cc99b) and the reference project
(928e7b9), 2026-12-27 — structure/behaviour only. No code, layout or
assets were copied from the reference feature set; IcyNG's own code is original
and GPL-3.0. Every capability below is either a pinned, unmodified
official core (hashes in NOTICES.md) or an original implementation.

## What the reference feature set are built from, and the IcyNG equivalent

| Reference component | Role there | IcyNG |
|---|---|---|
| AndroidLibXrayLite (patterniha fork, submodule) | Xray core in-process: protocols, TUN, dialMode/finalMask, MASQUE/WARP | Same pinned core v26.12.30, unmodified `libv2ray.aar` (LGPL-3.0 wrapper / MPL-2.0 Xray-core), SHA-256 in NOTICES.md |
| hev-socks5-tunnel (heiher, submodule, MIT) | TUN→SOCKS front-end (hev tun mode) | Not needed: the pinned Xray core owns the TUN inbound directly in IcyNG; no hev binary bundled |
| Aether (patterniha fork in the reference project; CluvexStudio upstream) | MASQUE/WireGuard/gool/mim engine, Psiphon carrier, handshake-via, NAT64 | Pinned official Aether v2.5.0 (AGPL-3.0) unmodified as `libaether.so` child process. No extra carrier binary in any APK |
| psiphon-tunnel-core (Psiphon Inc., GPL-3.0) | Psiphon carrier inside Aether | Bundled unmodified as shipped in the Aether tarball (`libpsiphon.so`); official signed server list only, no copied lists; Psiphon stays active in the internal line per the owner's direct instruction; no copied keys/data |
| patterniha/Xray-core (the reference project) | Windows Xray core with the same dialMode/MASQUE additions | Android side uses the same additions via AndroidLibXrayLite above; Windows IcyN is the other account's lane |
| sing-box (SagerNet, GPL-3.0) | TUIC/NaiveProxy/AnyTLS/ShadowTLS | Pinned official v1.14.12 android binaries unmodified as `libsingbox.so` child process, hashes in NOTICES.md |
| geoip.dat / geosite.dat (v2fly/XTLS data) | Routing geo data | As bundled in the pinned libv2ray.aar; updates SHA-256-verified |
| v2rayN / Avalonia / NuGet packages (the reference project base) | Windows UI framework | Not applicable: IcyNG UI is original Android Kotlin (zero Java since v2.92), no Avalonia/NuGet |
| SNI-Spoofing / MITM-DomainFronting / Serverless-for-Iran (patterniha) | dialMode Decoy222/oob/ttl, custom MITM/Serverless configs | Behaviour implemented originally: dialMode applied via the core's sockopt, Custom full-config profiles import/run/edit, asset-files card for own certs |

## Other bundled components

| Component | Version | License | Role |
|---|---|---|---|
| ZXing core | 3.5.3 | Apache-2.0 | QR decoding in the built-in scanner, unmodified Maven artifact |
| Vazirmatn font | bundled Regular/Medium/Bold | SIL OFL 1.1 | fa/en typography |
| Android SDK platform/build-tools | 36 / 36.0.0 | Android SDK license | Build only, not shipped |

No telemetry/analytics SDK, no downloaded executable code.
In-app update install exists only for the signed GitHub
release of this app (REQUEST_INSTALL_PACKAGES), user-confirmed. Engines run as child processes from the app's
native library directory; the app's own package is excluded from
the TUN so engine traffic never loops.
