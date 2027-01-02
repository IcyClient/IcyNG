# Engines / cores matrix (Android IcyNG)

| Project | In IcyNG Android | Version / role | License |
|---|---|---|---|
| Xray-core (patterniha fork via AndroidLibXrayLite) | yes, main core | v26.12.30, VLESS/VMess/Trojan/SS/WG/HY2/MITM/Serverless | MPL-2.0 |
| V2fly / V2rayN | no separate core (geo data sources only; geo data only) | — | MIT / GPL-3.0 |
| Aether | yes | v2.5.0, MASQUE/WG/gool/MiM + Psiphon | AGPL-3.0 |
| hev-socks5-tunnel | yes, optional Hev TUN (default off) | 2.21.0 pinned AAR, TUN→authenticated SOCKS TCP+UDP | MIT |
| Psiphon (libpsiphon) | yes, inside Aether only (no standalone profile) | handshake/chain/reverse/only inside Aether | GPL-3.0 |
| Hysteria2 | via Xray | protocol, no separate binary | MIT (upstream) |
| Hysteria v1 | yes, child-process engine profile (`hysteria://`) | v1.3.5 self-built from pinned official source (tools/build-hysteria1.sh, no gpl tag); upstream publishes no Android v1 binary; arm64-v8a/armeabi-v7a/x86_64 only (no x86; engine reports NR:hysteria1-engine-missing there); authenticated SOCKS5 behind EngineSocksGateway; never dialed as hy2 | MIT |
| Mihomo | NOT bundled (decision documented below) | v1.19.36 evaluated | GPL-3.0 |
| Brook / Overtls / Shadowquic / Mieru / Juicity | out of scope; not bundled | — | various |

Removed in vc32700: the sing-box engine/library and TUIC,
NaiveProxy, AnyTLS, ShadowTLS with it; standalone Psiphon
profiles/`psiphon://` (Psiphon inside Aether stays); Clash YAML
import; `FLAG_SECURE`. See docs/CHUNK-VC32700-REMOVALS.md.
Required native libraries: x86 = libgojni +
libhev-socks5-tunnel (AARs, no jniLibs .so; Aether/Psiphon/
Hysteria1 report unavailable there); arm64-v8a / armeabi-v7a /
x86_64 = libaether + libpsiphon + libhysteria1 +
libicybindshim (jniLibs) + libgojni + libhev-socks5-tunnel
(AARs). Every native gate (fetch-cores, Gradle
verifyNativeLibs, check-native, check-apk, build-manual,
generate-sbom) requires exactly this set; any other library
is unexpected and fails closed. Root mode and Tor were
removed completely: stored rootMode fails by name
(NR:root-removed) and stored Tor profiles / Tor-transport choices fail
closed (unsupported:tor-removed), with user data preserved.
Psiphon runs only inside Aether and must exit in the
user-selected country or fail. Windows lane (IcyN) is
stopped and separate; nothing above is a Windows claim.

## Mihomo decision (v3.04): not bundled

Mihomo (evaluated at v1.19.36, GPL-3.0) is deliberately NOT added
to IcyNG Android in this build:

- Distribution shape: upstream ships official Android binaries,
  but there is no official AAR; integrating it means vendoring
  and maintaining a native binary ourselves per ABI.
- Overlap: its protocol surface largely duplicates what Xray
  already covers in this app, so it adds another core for
  mostly the same configs.
- Size: tens of MB of additional native payload across ABIs.
- 16KB page alignment of its Android binaries is unverified.
  (libpsiphon is no longer an open alignment blocker: it was
  rebuilt and measured 16KB-aligned on arm64-v8a/armeabi-v7a/
  x86_64 in fix6; real-phone 16KB evidence is still open.)
- Scope: it is outside the reference scope this app follows.
- Attack surface: its external controller / updater would have
  to be disabled and kept disabled, and audited per release.

Revisit only with a main-account decision that accepts the
size, the vendoring/maintenance cost, and a verified 16KB
alignment result. Nothing in the UI claims Mihomo support.
