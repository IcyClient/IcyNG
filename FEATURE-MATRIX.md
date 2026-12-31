# IcyNG feature matrix — the reference feature set scope (historical v2.91 basis; not v3.04 evidence)

> Current ledger: 0/870 phone-closed; 16KB bad=4 open; full JVM results are recorded in the external release evidence for the exact source hash they ran on, not inside this tree; a JVM result does not transfer to a different hash and is not phone evidence. ✅/🧪 below are not pass evidence.
> Status here is implementation scope only, NOT QA pass status.
> Current QA: docs/QA306-STATUS.md (179 open / 77 partial /
> 50 phone / 0 passed; 286+50, 8 P1 open).

Scope rule (Ali, 2026-12-27): IcyNG contains **only the reference feature set
features**. Everything else was deleted from the app and from this
matrix in v2.8 — not hidden. Original blue-black identity, original
code/icons; no the reference project code/UI copied. Status key: ✅ implemented,
🧪 JVM-tested (synthetic), 📱 needs real-device proof (no emulator or
test device was available here; TUN/exit-IP/leak are unproven on
hardware).

## Config list & import

| Feature | Status |
|---|---|
| Config list grouped by subscription / Default with counter | ✅ |
| Row: name, orange type chip, address, ping chip | ✅ |
| Add menu: QR, clipboard, local file | ✅ |
| Add menu: policy group, proxy chain | ✅ |
| Manual editor field-by-field: VMess, VLESS, SS, SOCKS, HTTP, Trojan, WireGuard, Hysteria2, MASQUE | ✅ 🧪 round-trip |
| Aether manual + editor (all fields) | ✅ 🧪 |
| Psiphon: off / inside / outside / only | ✅ 🧪 |
| Exit country: MASQUE/WARP anycast honest (no promise), Psiphon region | ✅ 🧪 parser |
| Search, sort by ping/name/protocol | ✅ 🧪 |
| Real-delay ping test all + sort | ✅ |
| Cleanup duplicates/invalid; copy link, rename, delete, edit | ✅ 🧪 |
| JSON import (Xray/sing-box outbounds; former row 36 kept) | ✅ 🧪 |

## Subscriptions

| Feature | Status |
|---|---|
| Update (manual + auto), test, sort | ✅ |
| Quota / expiry / remaining / device limit display | ✅ 🧪 |
| Support link display + open with domain confirmation | ✅ |
| Announce display | ✅ |

## Protocols / engines

| Feature | Status |
|---|---|
| VMess, VLESS, Shadowsocks, SOCKS, HTTP, Trojan, WireGuard, Hysteria2, MASQUE (Xray) | ✅ 🧪 |
| TUIC, AnyTLS, NaiveProxy, ShadowTLS (sing-box, the reference project) | ✅ 🧪 |
| Aether MASQUE/WireGuard + Psiphon inside Aether | ✅ 🧪 |

| Custom full Xray config (Serverless/MITM-DomainFronting) import + run + edit | ✅ 🧪 |
| Asset files import/list/delete (mycert.crt/key, geo) | ✅ |
| SNI spoofing dialMode Decoy222/oob/ttl + decoy SNI presets | ✅ 🧪 |
| Edit every config in-app, all the reference project advanced fields | ✅ 🧪 |
| Only last ping type on card; no-answer = -1 ms | ✅ 🧪 |
| Cleanup remove duplicate/invalid; grouping subscription/protocol/favorites; sort fastest ping/name/protocol | ✅ 🧪 |

## Routing & settings

| Feature | Status |
|---|---|
| Custom rules add/delete/list | ✅ 🧪 |
| Iran bypass, block ads, IPv6 | ✅ 🧪 |
| Per-app proxy (launcher-intent app list, no QUERY_ALL_PACKAGES) | ✅ 🧪 store format |
| DNS single server, plain/DoH/TCP mode | ✅ 🧪 |
| Fragment, MTU, proxy-only, LAN allow (no credentials), block QUIC | ✅ 🧪 |
| Kill switch | ✅ |
| Policy-group strategies (leastPing/roundRobin/random/first/sticky) in group editor | ✅ 🧪 |
| Backup/restore (encrypted) | ✅ 🧪 |
| Geo data update with SHA-256 verify + rollback (data files only, never executable code) | ✅ 🧪 |
| Live log + explicit error stage | ✅ |
| Apps & routing tab: per-app, Iran-direct, ad blocking, default-off +18 blocking (user toggle) | ✅ 🧪 |
| Update tab: stable/pre-release channels, installed-ABI asset, in-app verified download + system installer | ✅ 🧪 |
| Widget / QS tile / notification (connect/disconnect/restart) | ✅ |
- Eight themes (blue default/teal/violet/amber/amoled/rose/mono/green) + dynamic color, dark/light.

## Deleted / out of scope (v2.8 appendix)

Removed from code, UI, strings, help, tests and this matrix:

- Smart Connect everywhere (button, notification, widget, service
  action, failover-to-other-config). Plain auto-reconnect to the same
  profile remains.
- Ready combos + advanced combos + chain-to-combo pickers
  (`Combos.java`, ready group). Aether profiles cover the
  MASQUE/Psiphon/WARP combinations; generic proxy chain and
  policy group remain.
- Diagnostics card + `Diagnostics.java`, self-test card, keys
  toolbox card, standalone scanners card (clean-IP/DNS/SNI/WARP scan
  and WARP profile generation). Only the Aether editor endpoint scan
  remains.
- Engines page/card and separate update page/card
  (`CoreUpdate.java` registry). A minor simple update check remains
  inside the About card only; geo update is a plain data update.
- Update manifest/channels/skip/remind/banner (`UpdateManifest.java`).
- Privacy card (screenshot block, clipboard auto-clear, emergency
  wipe, `Privacy.java`); former row 169 deleted.
- Renewal/payment reminders, alarms, portal reminder card; former
  row 202 deleted. Support link display/open remains.
- HWID toggle/header.
- DNS group/pool/DNSCrypt (`DnsGroup.java`); former row 123 deleted.
  Single DNS + plain/DoH/TCP remains.
- Global balancer settings, sing-box urltest/keep-top/region/
  sleeping; former rows 111/112 deleted as out of scope.
  Policy-group editor strategies remain.
- LAN share username/password setup. Allow-LAN toggle remains
  (no-auth inbounds, off by default).
  palette; appearance system/dark/light remains.
- Organize extras: pin/favorite group, protect profile, validate
  menu, multi-format export (Clash/sing-box/WG/JSON), export TXT,
  stats line.
- `Extras.java` entirely: rules presets (anti-sanction/Iran
  firewall), offline rules test. Custom rules remain.
- AntiDPI global decoy222/parsa222 fields. Fragment and
  profile-param cipherSuites/fp=unsafe/dialMode/ECH remain.
- Extra protocols and DNS tunnels outside the reference feature set (e.g.
  `dnst://`) removed from parser/UI.
- Other-project rows from the former 213-row matrix (rows 121/173
  and all non-the reference feature set rows) deleted; row 36 (JSON import) kept.
- Help sections for all deleted features.
