# IcyNG feature matrix — current scope (v3.04 / vc33000, fix7 scope; implementation scope, not QA evidence)

> Current status: 0 phone-closed; libpsiphon rebuilt and measured 16KB-aligned on arm64-v8a/armeabi-v7a/x86_64 in fix6 (the old tarball measured 0x1000/non-congruent 2026-12-31), but real-phone 16KB evidence is still open; app/gradle.lockfile is still absent (build lane generates it; dependency locking fails closed until then); full JVM results are recorded in the external release evidence for the exact source hash they ran on, not inside this tree; a JVM result does not transfer to a different hash and is not phone evidence. ✅/🧪 below are not pass evidence.
> Status here is implementation scope only, NOT QA pass status.
> Current QA: docs/QA306-STATUS.md (179 open / 77 partial /
> 50 phone / 0 passed; 286+50, 8 P1 open).

Scope rule: IcyNG contains **only the in-scope features below**.
Everything else was deleted from the app and from this matrix —
not hidden. Original blue-black identity and icons; Xray wiring
adaptation and GPL-3.0 attribution are recorded in NOTICE.md,
NOTICES.md and CREDITS.md; no other client's UI/assets/keys/data
copied. vc32700 removals are listed in
docs/CHUNK-VC32700-REMOVALS.md. Status key: ✅ implemented,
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
| Psiphon inside Aether only (no standalone Psiphon profile / `psiphon://`) | ✅ 🧪 |
| Exit country: MASQUE/WARP anycast honest (no promise), Psiphon region | ✅ 🧪 parser |
| Search, sort by ping/name/protocol | ✅ 🧪 |
| Real-delay ping test all + sort | ✅ |
| Cleanup duplicates/invalid; copy link, rename, delete, edit | ✅ 🧪 |
| Xray JSON import for kept protocols (typed outbounds rejected; former row 36) | ✅ 🧪 |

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
| VMess, VLESS, Shadowsocks, SOCKS, HTTP, Trojan, WireGuard, Hysteria2 via Xray, MASQUE (Xray) | ✅ 🧪 |
| Aether MASQUE/WireGuard + Psiphon inside Aether | ✅ 🧪 |
| Hysteria v1 (arm64-v8a/armeabi-v7a/x86_64; no x86 build) | ✅ 🧪 |

| Custom full Xray config (Serverless/MITM-DomainFronting) import + run + edit | ✅ 🧪 |
| Asset files import/list/delete (mycert.crt/key, geo) | ✅ |
| SNI spoofing dialMode Decoy222/oob/ttl + decoy SNI presets | ✅ 🧪 |
| Edit every config in-app, all advanced fields | ✅ 🧪 |
| Only last ping type on card; no-answer = -1 ms | ✅ 🧪 |
| Cleanup remove duplicate/invalid; grouping subscription/protocol/favorites; sort fastest ping/name/protocol | ✅ 🧪 |

## Routing & settings

| Feature | Status |
|---|---|
| Custom rules add/delete/list | ✅ 🧪 |
| Iran bypass, block ads, IPv6 | ✅ 🧪 |
| Per-app proxy (all installed apps via QUERY_ALL_PACKAGES; Play Permissions Declaration required) | ✅ 🧪 store format |
| DNS single server, plain/DoH/TCP mode | ✅ 🧪 |
| Fragment, MTU, proxy-only, LAN allow (authenticated proxy credentials required; closed without them), block QUIC | ✅ 🧪 |
| Kill switch | ✅ |
| Policy-group strategies (leastPing/roundRobin/random/first/sticky) in group editor | ✅ 🧪 |
| Backup/restore (encrypted) | ✅ 🧪 |
| Geo data update with SHA-256 verify + rollback (data files only, never executable code) | ✅ 🧪 |
| Live log + explicit error stage | ✅ |
| Apps & routing tab: per-app, Iran-direct, ad blocking, default-off +18 blocking (user toggle) | ✅ 🧪 |
| Update tab: stable/pre-release channels, installed-ABI asset + digest shown, notify-only (opens the official release page in the browser; no in-app APK download/install) | ✅ 🧪 |
| Widget / QS tile / notification (connect/disconnect/restart) | ✅ |
- Five themes (blue default/teal/violet/amoled/rose) + dynamic color, dark/light.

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
- Global balancer settings, urltest/keep-top/region/sleeping
  (the former sing-box urltest row); former rows 111/112 deleted
  as out of scope, and the sing-box engine itself was removed
  in vc32700. Policy-group editor strategies remain.
- LAN share without authentication. Allow-LAN toggle remains
  but requires the proxy username+password (validate() rejects
  empty credentials; off by default).
  palette; appearance system/dark/light remains.
- Organize extras: pin/favorite group, protect profile, validate
  menu, multi-format export, export TXT,
  stats line.
- `Extras.java` entirely: rules presets (anti-sanction/Iran
  firewall), offline rules test. Custom rules remain.
- AntiDPI global decoy222/parsa222 fields. Fragment and
  profile-param cipherSuites/fp=unsafe/dialMode/ECH remain.
- Extra protocols and DNS tunnels outside the scope above (e.g.
  `dnst://`) removed from parser/UI.
- Other-project rows from the former 213-row matrix (rows 121/173
  and all out-of-scope rows) deleted; row 36 (JSON import) kept.
- Help sections for all deleted features.

## Removed in vc32700 (v3.04)

Deleted from code, UI, strings, help, tests and this matrix;
see docs/CHUNK-VC32700-REMOVALS.md for migration/drop behaviour:

- sing-box engine/library (`libsingbox.so`) completely, and with
  it TUIC, NaiveProxy, AnyTLS and ShadowTLS.
- Standalone Psiphon profiles and `psiphon://` links. Psiphon
  inside Aether remains.
- Clash YAML import (typed JSON import for kept protocols
  remains).
- `FLAG_SECURE` screenshot blocking.

## Removed in vc33000 fix6

- Root mode and Tor (standalone `tor://` profiles and the
  Aether Tor-transport chain), with their binaries, settings,
  selectors and execution paths. Stored user data is preserved
  fail-closed (`unsupported:tor-removed` / `NR:root-removed`),
  never silently deleted or rerouted.
