# Credits & third-party components — IcyNG

IcyNG's UI, layouts, icons and texts were written for this project.
Xray outbound/inbound/routing/DNS wiring behavior in `XrayConfig.kt`
was adapted from PattNG (GPL-3.0), credited below, and integrated with
IcyNG's security, Serverless/MITM, hev TUN and feature-removal rules.
No PattNG UI, graphics, assets, keys, user data or Psiphon server list
was copied. Other projects below are credited either because their
**core/library is used as a dependency** (under its own license) or
because their **feature ideas inspired** IcyNG features.

## Cores & libraries used as dependencies

| Component | Author / org | Repository | License | How used |
|---|---|---|---|---|
| Xray-core | XTLS | https://github.com/XTLS/Xray-core | MPL-2.0 | VPN/proxy engine inside the Android library below |
| AndroidLibXrayLite (`libv2ray.aar`) v26.12.30 | patterniha (fork of 2dust) | https://github.com/patterniha/AndroidLibXrayLite | LGPL-3.0 | Android library wrapping Xray-core (dialMode/Decoy222, MASQUE/WARP, WireGuard, finalmask); used unmodified as a library, replaceable by the user |
| geoip.dat / geosite.dat | as bundled in AndroidLibXrayLite (v2fly/XTLS community data) | https://github.com/v2fly/geoip · https://github.com/v2fly/domain-list-community | MIT / CC-BY-SA-4.0 (upstream data) | Routing rule data shipped inside the AAR |

| Aether v2.5.0 (`libaether.so`) | CluvexStudio | https://github.com/CluvexStudio/Aether | AGPL-3.0 | MASQUE/WireGuard/gool/mim engine, bundled unmodified as a child process; corresponding source at the upstream repo, same version |
| hev-socks5-tunnel 2.21.0 (`hev-socks5-tunnel.aar`) | heiher | https://github.com/heiher/hev-socks5-tunnel | MIT | Optional Hev TUN front-end (vc32800), official prebuilt Android AAR used unmodified, pinned SHA-256 |
| Hysteria v1.3.5 (`libhysteria1.so`) | Aperture Internet Laboratory (apernet) | https://github.com/apernet/hysteria | MIT | Extra engine child process for hysteria:// v1 profiles, built from pinned official source (tools/build-hysteria1.sh); SHA-256 pinned in fetch-cores.sh/app/build.gradle/NOTICES.md |
| Psiphon tunnel core (`libpsiphon.so`) | Psiphon Inc. | https://github.com/Psiphon-Labs/psiphon-tunnel-core | GPL-3.0 | Bundled unmodified as shipped in the Aether tarball; server list is core-managed (official signed list only) |
| PattNG | PattNG contributors | (source supplied by the project owner) | GPL-3.0 | Xray outbound/inbound/routing/DNS wiring behavior adapted into `XrayConfig.kt`; no UI/graphics/assets/keys/user data/Psiphon list copied |


## Feature inspiration (ideas only, nothing copied)

Scope is the feature set in FEATURE-MATRIX.md only.

| Project | Author / org | Repository | License | What inspired IcyNG |
|---|---|---|---|---|
| v2rayNG lineage | 2dust | https://github.com/2dust/v2rayNG | GPL-3.0 | Widget/tile/notification pattern |

Private built-in subscriptions/free-profile secrets of those projects
were **not** transferred and are not part of IcyNG.

## Fonts & assets

Vazirmatn font (Regular/Bold) — SIL OFL 1.1 —
https://github.com/rastikerdar/vazirmatn — bundled in `res/font` for
fa+en typography. Launcher icons and in-app graphics are original.

## License of IcyNG itself

IcyNG's own code: **GNU GPL-3.0** (see [LICENSE.md](LICENSE.md)).
Rationale and alternatives: [docs/LICENSE-CHOICE.md](docs/LICENSE-CHOICE.md).

- ZXing core 3.6.0 (Apache-2.0): QR decode and encode.
- Kotlin stdlib 2.0.21 (Apache-2.0).
- Serverless-for-Iran / MITM-DomainFronting: reference only.
