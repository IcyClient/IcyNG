# Engines / cores matrix (Android IcyNG)

| Project | In IcyNG Android | Version / role | License |
|---|---|---|---|
| Xray-core (patterniha fork via AndroidLibXrayLite) | yes, main core | v26.12.30, VLESS/VMess/Trojan/SS/WG/HY2/MITM/Serverless | MPL-2.0 |
| V2fly / V2rayN | no (Windows client; geo data sources only) | — | MIT / GPL-3.0 |
| sing-box | yes, child process | v1.14.12, TUIC/Naive/AnyTLS/ShadowTLS (HY2 via Xray) | GPL-3.0 |
| Aether | yes | v2.5.0, MASQUE/WG/gool/MiM + Psiphon | AGPL-3.0 |
| Psiphon (libpsiphon) | yes via Aether | handshake/chain/reverse/only | GPL-3.0 |
| Hysteria2 | via Xray + sing-box | protocol, no separate binary | MIT (upstream) |
| TUIC / NaiveProxy | via sing-box | protocol | GPL-3.0 / BSD |
| Mihomo | NOT bundled (decision documented below) | v1.19.36 evaluated | GPL-3.0 |
| Brook / Overtls / Shadowquic / Mieru / Juicity | not in the reference feature set scope; not bundled | Windows lane evaluates | various |

Windows lane (IcyN): V2rayN/V2fly/Xray/Mihomo/Naiveproxy/Tuic/sing-box/
Juicity/Hysteria2/Brook/Overtls/Shadowquic/Mieru/Aether — license +
real Windows test per core, pinned versions only.

## Mihomo decision (v3.04): not bundled

Mihomo (evaluated at v1.19.36, GPL-3.0) is deliberately NOT added
to IcyNG Android in this build:

- Distribution shape: upstream ships official Android binaries,
  but there is no official AAR; integrating it means vendoring
  and maintaining a native binary ourselves per ABI.
- Overlap: its protocol surface largely duplicates what Xray
  and sing-box already cover in this app, so it adds a third
  core for mostly the same configs.
- Size: tens of MB of additional native payload across ABIs.
- 16KB page alignment of its Android binaries is unverified,
  while libpsiphon/libsingbox alignment is already an open
  release blocker.
- Scope: it is outside the the reference feature set reference scope this
  app follows.
- Attack surface: its external controller / updater would have
  to be disabled and kept disabled, and audited per release.

Revisit only with a main-account decision that accepts the
size, the vendoring/maintenance cost, and a verified 16KB
alignment result. Nothing in the UI claims Mihomo support.
