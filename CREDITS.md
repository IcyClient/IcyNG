# Credits & third-party components — IcyNG

IcyNG is an original app: its code, UI, layouts, icons and texts were
written for this project. The projects below are credited either because
their **core/library is used as a dependency** (under its own license) or
because their **feature ideas inspired** IcyNG features (reimplemented
from scratch; no code, UI, layouts, assets or texts copied).

## Cores & libraries used as dependencies

| Component | Author / org | Repository | License | How used |
|---|---|---|---|---|
| Xray-core | XTLS | https://github.com/XTLS/Xray-core | MPL-2.0 | VPN/proxy engine inside the Android library below |
| AndroidLibXrayLite (`libv2ray.aar`) v26.12.27 | patterniha (fork of 2dust) | https://github.com/patterniha/AndroidLibXrayLite | LGPL-3.0 | Android library wrapping Xray-core (dialMode/Decoy222, MASQUE/WARP, WireGuard, finalmask); used unmodified as a library, replaceable by the user |
| geoip.dat / geosite.dat | as bundled in AndroidLibXrayLite (v2fly/XTLS community data) | https://github.com/v2fly/geoip · https://github.com/v2fly/domain-list-community | MIT / CC-BY-SA-4.0 (upstream data) | Routing rule data shipped inside the AAR |

| Aether v2.5.0 (`libaether.so`) | CluvexStudio | https://github.com/CluvexStudio/Aether | AGPL-3.0 | MASQUE/WireGuard/gool/mim engine, bundled unmodified as a child process; corresponding source at the upstream repo, same version |
| Psiphon tunnel core (`libpsiphon.so`) | Psiphon Inc. | https://github.com/Psiphon-Labs/psiphon-tunnel-core | GPL-3.0 | Bundled unmodified as shipped in the Aether tarball; server list is core-managed (official signed list only) |

| sing-box v1.14.11 (`libsingbox.so`) | SagerNet (nekohasekai) | https://github.com/SagerNet/sing-box | GPL-3.0 | Second engine for TUIC/NaiveProxy/AnyTLS/ShadowTLS, official android release binary bundled unmodified as a child process (no official libbox AAR in release assets); corresponding source at the upstream repo, tag v1.14.11 |

## Feature inspiration (ideas only, nothing copied)

Scope is PattNG/PattN features only (see FEATURE-MATRIX.md).

| Project | Author / org | Repository | License | What inspired IcyNG |
|---|---|---|---|---|
| PattNG / PattN | patterniha | https://github.com/patterniha/PattNG | GPL-3.0 | Feature scope: grouped config list, add menu, routing options, per-app proxy |
| v2rayNG lineage | 2dust | https://github.com/2dust/v2rayNG | GPL-3.0 | Widget/tile/notification pattern |

Private built-in subscriptions/free-profile secrets of those projects
were **not** transferred and are not part of IcyNG.

## Fonts & assets

Vazirmatn font (Regular/Medium/Bold) — SIL OFL 1.1 —
https://github.com/rastikerdar/vazirmatn — bundled in `res/font` for
fa+en typography. Launcher icons and in-app graphics are original.

## License of IcyNG itself

IcyNG's own code: **GNU GPL-3.0** (see [LICENSE](LICENSE)).
Rationale and alternatives: [docs/LICENSE-CHOICE.md](docs/LICENSE-CHOICE.md).
