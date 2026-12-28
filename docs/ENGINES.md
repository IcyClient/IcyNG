# Engines / cores matrix (Android IcyNG)

| Project | In IcyNG Android | Version / role | License |
|---|---|---|---|
| Xray-core (patterniha fork via AndroidLibXrayLite) | yes, main core | v26.12.27, VLESS/VMess/Trojan/SS/WG/HY2/MITM/Serverless | MPL-2.0 |
| V2fly / V2rayN | no (Windows client; geo data sources only) | — | MIT / GPL-3.0 |
| sing-box | yes, child process | v1.14.11, TUIC/Naive/AnyTLS/ShadowTLS/HY2 | GPL-3.0 |
| Aether | yes | v2.5.0, MASQUE/WG/gool/MiM + Psiphon | AGPL-3.0 |
| Psiphon (libpsiphon) | yes via Aether | handshake/chain/reverse/only | GPL-3.0 |
| Hysteria2 | via Xray + sing-box | protocol, no separate binary | MIT (upstream) |
| TUIC / NaiveProxy | via sing-box | protocol | GPL-3.0 / BSD |
| Mihomo | NOT in UI — awaiting main-account size/API decision | — | GPL-3.0 |
| Brook / Overtls / Shadowquic / Mieru / Juicity | not in PattNG/PattN scope; not bundled | Windows lane evaluates | various |

Windows lane (IcyN): V2rayN/V2fly/Xray/Mihomo/Naiveproxy/Tuic/sing-box/
Juicity/Hysteria2/Brook/Overtls/Shadowquic/Mieru/Aether — license +
real Windows test per core, pinned versions only.
