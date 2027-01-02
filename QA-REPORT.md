# IcyNG v1 — QA / Debug Report (2026-12-27)

> Historical report only. Current status (v3.04 / vc33000, fix7 scope): 0 phone-closed and not phone-proven; libpsiphon rebuilt and measured 16KB-aligned on arm64-v8a/armeabi-v7a/x86_64 in fix6, real-phone evidence still open; app/gradle.lockfile still absent (build lane; dependency locking fails closed until then); F2 backup-restore limitation remains open; Root mode and Tor removed in fix6 with stored data preserved fail-closed; sing-box/TUIC/Naive/AnyTLS/ShadowTLS, standalone Psiphon, Clash YAML import and FLAG_SECURE removed in vc32700. PASS entries below are not evidence for the current build.

> **v2.8 note:** entries below are historical (v2.7 and earlier). In v2.8 the scope became PattNG/PattN only and many features named below (Smart Connect, scanners, diagnostics, engines/update center, privacy card, HWID/renewal, urltest, combos, dnst) were deleted. See FEATURE-MATRIX.md.


Scope honesty: this is v1. The full 110-feature union is in FEATURE-MATRIX.md
(v1=38, v2=46, v3=26). Features not implemented in v1 are NOT shown in the app
(no mock/placeholder/dead controls). Real connection/leak/speed on Ali's A54
are NOT verified here — no server was touched; synthetic/local tests only.

## What was tested
- Parser/config unit tests (tests/ParserTest.java, synthetic fake UUID/hosts/pin):
  13/13 PASS — VLESS WS+TLS, VLESS RAW+REALITY+Vision+ML-KEM-768 encryption,
  VLESS XHTTP+REALITY (mode/path), Hysteria2+Salamander+pinSHA256 (pin preserved,
  allowInsecure never emitted), hy2:// alias, base64 subscription decode,
  TUN+DNS routing present in full config and absent in probe config, bad links rejected.
- Core verification (historical, v1 era; superseded — current pinned core is AndroidLibXrayLite v26.12.30, libv2ray.aar 0fe8b144, see docs/CORE-UPDATE-CHECK-2026-12-31.md): AndroidLibXrayLite v26.12.22 libv2ray.aar
  SHA-256 6dd2e2a0d7a07713790b96109020667594db920153c5a0e924a7dbfa166330e0;
  Xray-core pseudo-version v1.260327.1-0.20261222153708 (from go.mod / native strings).
  Native arm64 lib contains mlkem, salamander, pinnedPeerCertSha256, xhttp,
  hysteria, finalmask, xtls-rprx-vision. API via javap: startLoop(config, tunFd),
  measureOutboundDelay, measureDelay, queryAllOutboundTrafficStats, initCoreEnv.
  Xray source checked: tun inbound reads xray.tun.fd; tlsSettings.pinnedPeerCertSha256
  accepts hex with/without colons; allowInsecure is REMOVED (error) so pin is mandatory
  for self-signed HY2; finalmask.udp salamander password; realitySettings
  password/shortId/spiderX; vless outbound encryption field.
- Build from clean via build-manual.sh (aapt2/javac/d8/zipalign/apksigner):
  SUCCESS. javac -Xlint:all clean except one deprecation note (Notification.Builder
  pre-API26 fallback, intentional for minSdk 24).
- APK verification: apksigner verify OK (v2+v3), zipalign OK,
  aapt2 badging: com.ali.icyng v1.0 (1), minSdk 24, targetSdk 34,
  native-code arm64-v8a + armeabi-v7a + x86 + x86_64 (universal, single file),
  label IcyNG, no required hardware features.
- Secret scan: no Altare/panel/host/config/subscription embedded in app source;
  test fixtures use example.com/example.net and fake credentials only.

## Every visible section is real
- Home route stations + orbit connect ring: wired to VpnService + core state.
- Smart Connect: real measureOutboundDelay per profile, picks lowest, connects.
- Exit IP: fetched through core SOCKS inbound (127.0.0.1:10808) only when connected.
- Servers: subscription fetch (plain/base64), paste links, select/delete/copy,
  ping-all (real core delay), latency-sorted list, protocol badges from parsed fields.
- Cockpit: real duration/traffic counters from core stats, server card + copy,
  live logs, honest leak-health text (no fake leak result).
- Tools toggles: Iran bypass / ad-block / IPv6 routing all change generated
  Xray config / TUN routes on next connect. About shows real core version.

## Logic review
- VpnService: IPv4 0.0.0.0/0 + IPv6 ::/0 into TUN (no IPv6 leak), DNS servers
  inside TUN, port 53 routed to core DNS outbound (no direct DNS), own package
  disallowed from TUN to prevent core socket loop, foreground notification with
  stop action, onRevoke/onDestroy cleanup, Persian error status + logs.
- Pin verification is never bypassed: insecure=1 in a link is ignored in favor
  of pinSHA256; no allowInsecure emitted.
- No secret logging: logs contain profile name/badge and core status only.

## Known limitations / blockers
- Java egress is blocked in this VM (transparent proxy rejects Java; sdkmanager
  and Gradle dependency downloads fail). Toolchain was installed from official
  tarballs/zips via curl; APKs are built with SDK build-tools directly.
  Gradle project files + wrapper are included for source delivery, but a
  Gradle/AGP build and Kotlin/Compose dependencies could not be fetched here —
  v1 UI is original Android Views (Java) implementing the hybrid design,
  not Compose. This is a build-environment limitation, not an app feature claim.
- D8 from build-tools 34 crashes on libv2ray classes; build-tools 35.0.0 works.
- Universal APK is ~60 MB (4 ABIs of Xray core + geoip/geosite assets).
- NOT verified without Ali's phone: actual connection for his 4 configs,
  IP/DNS/IPv6/WebRTC leak, speed/ping in Iran, battery, reconnect behavior.
  Ali imports his own subscription/configs himself; his server was not touched.

## Deliverables (same codebase/version, both apksigner-verified)
- IcyNG.apk — UNIVERSAL (arm64-v8a + armeabi-v7a + x86_64 + x86), minSdk 24,
  60,118,040 bytes, SHA-256 74fd3a59a8eed4b53739e7387b1f9498ca95153503425811b39860c49ea49c62
- IcyNG-arm64-v8a.apk — 64-bit phones only (Ali's A54 / most modern phones),
  minSdk 24, 19,907,330 bytes,
  SHA-256 5cacf8f09c17bf780ee558b746563f58f5f240f899df756e245356fdb23fc2ea
- Ali-Test-App.apk — minimal pipeline proof, com.ali.testapp, no native code
  (universal by nature), 12,789 bytes,
  SHA-256 a0f321b26a8c19319f2f3e7a1d5c5f3d049b55445464fc143266dc134bf939be

## v1.1 (2026-12-27) — languages, widget, notification, icons, themes

Scope: full fa/en localization + system-default detection, home-screen
widget, designed notification (disconnect/restart/smart + live speed),
"Icy" launcher icons with picker, dark/light/system + 5 themes.
Hiddify was added by Ali as a fifth feature source; its features are NOT
half-built into v1.1 — a separate pass updates FEATURE-MATRIX.md phasing.

- Localization: all user-visible strings moved to res/values (en) +
  res/values-fa (fa), 150 keys each, identical key sets and format
  specifiers (tests/LanguageTest.java 27/27 PASS). Language setting:
  System default (first launch) / Persian / English, persisted, applied
  immediately via recreate (configs/settings/connection untouched).
  System detection: fa* -> Persian RTL, en* -> English LTR, other locales
  -> English LTR fallback; following phone language when set to System.
  Full RTL/LTR mirroring (route arrow flips), localized digits/duration/
  traffic; IPs/configs stay LTR mono. Grep audit: zero Persian UI strings
  in Java (only the 10-char Persian digit table in MainActivity).
- Widget (IcyWidgetProvider, resizable, fa/en name+description in picker):
  real state/server/protocol/ping/live speed/session from IcyVpnService
  (single source of truth) + persisted selected profile; connect/
  disconnect toggle, Smart Connect, tap opens app; VPN-consent case opens
  app to request permission. Updates on state change + every 2s while
  connected; after reboot/process death it truthfully shows disconnected.
- Notification: designed foreground notification, expanded view with real
  download/upload speed (~1s), ping, session traffic/duration, exit IP
  fetched only through the tunnel (unknown until measured, never faked).
  Actions: Disconnect, Restart (same config), Fastest (real measure +
  switch). POST_NOTIFICATIONS requested on Android 13+; denial explained
  in-app and VPN still works.
- Icons: 6 original variants (blue, white, teal, violet, amber,
  monochrome), each with bold readable "Icy" text, adaptive + round +
  monochrome themed icon, all densities; in-app picker via activity-alias
  (exactly one enabled, enable-new-first + DONT_KILL_APP, persisted).
  Previews: your_files/IcyNG-icon.png, your_files/IcyNG-icons.png.
  Notification small icon stays a simple monochrome orbit glyph.
- Appearance/themes: System/Dark/Light(white) + 5 themes (blue+black,
  AMOLED, teal, violet, amber graphite), each dark+light, persisted,
  applied immediately to app + widget; notification accent follows theme;
  status/navigation bars adapt. Contrast (tests/ThemeTest.java 47/47):
  text, muted, accent and onPrimary all >= 4.5:1 in all 10 theme/modes
  (measured table in test output; weakest onPrimary 5.02:1).
- Tests: ParserTest 13/13, LanguageTest 27/27, ThemeTest 47/47 PASS.
- APKs v1.1 (versionCode 2), same debug signing key as v1
  (cert SHA-256 ce2767c028d49b3a34ea1a55ca70fa0691d6d21dea85aea05b4f9a27480a0b1c,
  in-place upgrade), apksigner verify OK (v2+v3), minSdk 24/target 34:
  - IcyNG.apk UNIVERSAL (arm64-v8a+armeabi-v7a+x86+x86_64),
    60,585,457 bytes, SHA-256 5c20b3d52c62a26e2fc518e2cd58108c88ed6c0aa0e469236a68325c49c7c0ef
  - IcyNG-arm64-v8a.apk (64-bit phones / Ali's A54),
    20,374,747 bytes, SHA-256 e4a97e1b7ed3164b9f47397e872dee7558fd2a6f71fc42f8d4f5e3fce52190b9
- Phone-only verification (Ali's A54): real connection/leak/speed, widget
  placement + actions, notification actions, launcher icon switching
  (behavior/timing varies by launcher), language/theme switching live.

## Compatibility matrix (stage 1 audit, 2026-12-27; stage 3 finalizes)

Target: installable on all phones with Android > 10; minSdk stays 24,
universal APK carries arm64-v8a + armeabi-v7a + x86_64 + x86 (Xray).
Aether/Psiphon ship (historical: lyrebird removed, not shipped in current version) for arm64-v8a/armeabi-v7a/x86_64 only
(no upstream x86 build) and report unavailable honestly on x86.

| Android | API | Notes / guards in code |
|---|---:|---|
| 10 | 29 | Baseline target. QS tile subtitle guarded >=29; VpnService.Builder.setMetered guarded >=29; per-app routing (API 21+); exec of libaether.so from nativeLibraryDir (extractNativeLibs + legacy packaging) — never from filesDir (W^X). |
| 11 | 30 | Package visibility: per-app picker (stage 2) must handle QUERY_ALL_PACKAGES policy / intent queries; VPN + widget + icon aliases unaffected. |
| 12 | 31 | PendingIntent mutability explicit (FLAG_IMMUTABLE everywhere); exact alarms NOT used (inexact setAndAllowWhileIdle for subscription refresh); splash/overscroll defaults only. |
| 13 | 33 | POST_NOTIFICATIONS requested at runtime (guarded >=33); per-app language via in-app switcher (no API dependency); themed icons optional. |
| 14 | 34 | Foreground service type specialUse in manifest + PROPERTY_SPECIAL_USE_FGS_SUBTYPE + FOREGROUND_SERVICE_SPECIAL_USE permission; startForeground(type) guarded >=34; TileService.startActivityAndCollapse(PendingIntent) guarded >=34 with legacy fallback. |
| 15 | 35 | Edge-to-edge / FGS timeouts: VPN FGS is user-started; no BOOT_COMPLETED FGS start (boot receiver only reschedules subscription alarms); 16 KB page-size devices: native libs are upstream builds — stage 3 must verify alignment on arm64. |

Known API-level caveats: java.util.Base64 / String.join require API 26+
on Android, so API 24/25 are best-effort only (Ali's target is >10);
InputStream.readAllBytes (API 33+) was removed. No feature hard-requires
an API above 29 without a guarded fallback.

## Proactive QA sweep (stage 1, 2026-12-27)

Found + fixed:
- IPv6 leak: with ipv6 pref off, no ::/0 route was added, so IPv6 could
  bypass the TUN on dual-stack networks. IPv6 is now always routed into
  the TUN; the pref only controls DNS query strategy.
- Kill switch: Builder.setBlocking(true) behind a pref toggle (API 29+
  guard), default off.
- Network change: default-network callback re-probes the tunnel and
  triggers recovery when the probe fails (auto-reconnect permitting).
- Storage corruption: StoreData.decode no longer throws on garbage;
  a decrypt-failed blob is backed up to dataEncCorrupt before any save
  overwrites it; encryption status surfaced in UI.
- Parser fuzz: 15 malformed links (empty/truncated/bad port/bad base64)
  never crash parse/import/connectability; ML-KEM encryption '+' kept.
- InputStream.readAllBytes (API 33+) removed for Android 10 compat.
- Vazirmatn OFL font bundled (Regular/Medium/Bold from official
  rastikerdar/vazirmatn repo, sha256 in NOTICES) and applied to fa+en
  text/buttons with system-font fallback below API 26.

Checked, no change needed: probe-before-CONNECTED, DNS intercepted to
dns-out, own package disallowed from TUN (engine loop guard), widget/
notification/tile actions, language/theme/icon switching, fa/en parity
207/207, theme contrast tests, inexact alarms, FGS type guards.

Remaining (honest): WebRTC in browsers/other apps cannot be controlled
by a VPN client (note string added; stage 2 surfaces it); live leak/
speed/Decoy222/Aether/Psiphon verification is phone-only (stage 3/A54);
16 KB page alignment of upstream native libs to verify in stage 3;
always-on VPN lockdown guidance belongs in stage 2 UI.

## v2.0 chunk (2026-12-27) — largest complete real chunk so far

NOT complete: the 213-row matrix is not fully implemented; v2.0 is an
increment, not a final claim. Phone-only verification still pending.

Built: com.ali.icyng v2.0 (versionCode 3), minSdk 24, targetSdk 34.
- IcyNG-arm64-v8a.apk 43,820,915 bytes
  SHA-256 bf99cdec4ce4cc275c503ced653a3379b673de18ae2bd9a46d6739fbba7109ae
- IcyNG.apk (universal arm64-v8a+armeabi-v7a+x86_64+x86) 131,115,724 bytes
  SHA-256 72ea29578efb055fc7c67f0865734bb43d592e29cdb8b6b4a0cfa0e69840bc69
- apksigner v2+v3 verified; signer cert SHA-256 ce2767c0…a0b1c, identical
  to v1.1 (upgrades in place). aapt2 badging verified ABIs/min/target.

In this chunk (real, wired): Aether/Psiphon engines bundled (historical note: lyrebird removed)
(arm64/armv7/x86_64; x86 honestly unavailable), patterniha Xray AAR
v26.12.27, Vazirmatn, QS tile, widget, 6 icons, offline fa/en Help
(14 sections), endpoint scanner card (WARP/clean-IP TCP probes, DNS
resolver probe, SNI TLS probe, cancel, apply-best, copy results),
WARP WireGuard profile generation, in-app update (GitHub Releases,
resumable download, mandatory SHA-256 + same-signer check,
PackageInstaller), Engines/core-update card (per-component versions,
official-source check, geo update + rollback, Psiphon list
core-managed only). fa/en strings 272/272 keys, format parity tested.

Tests: tests/run-tests.sh ALL PASSED — Security 18/18 (incl. 4000-case
parser fuzz + 2000-case JSON fuzz, no uncontrolled crash), Parser 13/13,
Protocols 39/39, Data 31/31, Routing 32/32, Aether 20/20, Scanner 19/19,
Engine 61/61, Theme 47/47, Language 27/27.

### Security audit (Ali: full security + safe access)
Fixed in v2.0:
- MainActivity exported=false (launcher via icon aliases only); other
  apps can no longer launch it with autoConnect/autoSmart extras.
- Widget toggle/smart moved to non-exported IcyWidgetActionReceiver;
  other apps cannot toggle the VPN by broadcast. Widget provider stays
  exported only for APPWIDGET_UPDATE.
- usesCleartextTraffic=false; subscription fetch is HTTPS-only and
  https->http redirect downgrade is refused.
- Update install refuses releases without a SHA-256 digest (hash was
  previously optional when absent); same-signer check remains mandatory.
- ApkProvider only serves read-only /update.apk.
- Updater.isValidRepo rejects ".." traversal segments.
- Aether insecure=1 profiles now flagged unsafe in UI classification.
Checked OK: least-privilege permissions (7: INTERNET, NETWORK_STATE,
FGS + SPECIAL_USE, POST_NOTIFICATIONS, BOOT_COMPLETED,
REQUEST_INSTALL_PACKAGES — no location/contacts/storage/camera);
AES-256-GCM AndroidKeystore storage (plaintext fallback only if
Keystore unavailable, surfaced in UI, corrupt blob preserved);
allowBackup=false + backup/data-extraction rules exclude everything;
no telemetry/analytics SDK; HY2 pinSHA256 preserved, allowInsecure
never emitted; no custom TrustManager/hostname verifier; PendingIntents
immutable except PackageInstaller status (explicit intent, required
mutable for result fill-in); core SHA-256 recorded in NOTICES.md;
secret scan clean (no server/panel/config/subscription/token in source).
Leak paths: IPv4+IPv6 always routed into TUN, DNS intercepted to core,
own package excluded from TUN, probe-before-CONNECTED, failure path
closes TUN+core (stopCoreOnly), kill-switch blocking mode API 29+.

Remaining honest limits: WebRTC inside browsers/other apps cannot be
controlled by a VPN client; native cores update via app update on
Android (W^X), geo data updates in place; Decoy222/Aether/Psiphon live
behaviour, real connection/leak/speed, widget/tile/notification actions
and icon/language/theme switching on a real phone are NOT verified
until Ali tests on his A54. Matrix rows beyond this chunk remain open.

Wiring-audit fixes after first v2.0 build (rebuilt, hashes above):
Smart Connect enters foreground immediately (FGS timeout), stop-during-
connect generation checks after Aether wait/probe, failover tried-set
cap + connectable-only candidates, subscription alarm 15-min backoff,
balancer pool filters engine/unsupported profiles, Iran-direct split
domain/ip rules, LAN setup enables sharing, PackageInstaller status
handled (pending user action), cockpit copy respects protected
profiles, core-check honest offline, geo rollback honest result,
exact-ABI/universal asset selection, resumable download truncation +
https-only, dead manual Psiphon-list APIs deleted, ticker removed on
destroy. Remaining known gaps (honest): signed-manifest UI path,
update banner/beta/skip, engines-card class/source detail, geo atomic
pair install in UI, health-monitor thread lifecycle, some hardcoded
English error/badge text, subscription quota/expiry UI. Next chunk.

## v2.1 chunk (2026-12-27) — update center + subscription cards

NOT complete: the 213-row matrix is still not fully implemented; v2.1 is
an increment, not a final claim. Phone-only verification still pending.

Built: com.ali.icyng v2.1 (versionCode 4), minSdk 24, targetSdk 34.
- IcyNG-arm64-v8a.apk 43,837,299 bytes
  SHA-256 1db555960b42e08df49bb0d8e52ff812500a4d8bb657ba402cb8a100e1cb4266
- IcyNG.apk (universal arm64-v8a+armeabi-v7a+x86_64+x86) 131,132,108 bytes
  SHA-256 92a40afb087e2eae4e59d3fb731433a02d663acbcf0638d430282aa516962897
- apksigner v2+v3 verified both; signer cert SHA-256 ce2767c0…a0b1c,
  identical to v1.1/v2.0 (upgrades in place). aapt2 badging verified
  ABIs/min/target; zipalign OK.

In this chunk (real, wired):
- Update center: stable/beta channel pick from the GitHub release list
  (drafts always excluded, prereleases beta-only), throttled 12h launch
  check with dismissible home banner, skip-version + remind-later (24h)
  persisted, last-checked shown, download size in the dialog.
- Signed-manifest UI path: when a release publishes latest.json (+.sig)
  the dialog shows fa/en changelog, engines-in-release and forced-note
  from the manifest, and states verified only when a pinned Ed25519 key
  exists and the signature checks out — otherwise honestly labelled
  unverified, with SHA-256 + same-signer still mandatory for install.
- Engines card detail: per-component class (D data OTA / C native core
  updates with app / N network-managed) and official source repo,
  geo status (updated marker hash vs bundled).
- Geo atomic-pair UI: both files download to staging, both published
  SHA-256 verified, then transactional pair install — on any failure
  nothing changes (pre-update snapshot restored); pair rollback.
- Subscription cards on Servers: quota used/total/percent + remaining,
  expiry date + days left (expired/expiring-soon highlighted), quota
  period, device limit, announcement, support URL, last updated, last
  error, per-subscription auto-update toggle, HWID consent toggle
  (random per-sub ID, default off), refresh, delete (pinned/selected
  stations survive). Unknown header fields labelled, never invented.
- Health/stats thread lifecycle: monitor threads are replaced (old
  interrupted), generation + thread-identity guards, daemon threads,
  stopCoreOnly interrupts monitors (never itself), network callback
  unregistered on destroy.
- Localized error text: no-APK-asset / offline / install-success version
  now fa/en strings; About shows the real installed version.
- fa/en strings 311/311 keys, format parity tested.

Tests: tests/run-tests.sh ALL PASSED — Security 18/18, Parser 13/13,
Protocols 39/39, Data 31/31, Routing 32/32, Aether 20/20, Scanner 19/19,
Engine 61/61, Update 25/25 (new: channel pick, CheckState round-trip,
manifest helpers, quota math, geo-pair transaction/rollback),
Theme 47/47, Language 27/27.

Remaining honest gaps: pinned manifest key (needs Ali's first signed
release), remaining matrix rows (parts of v2, most of v3), live
connection/leak/speed/Aether/Psiphon/widget/tile/notification/icon/
language/theme verification on a real phone (Ali's A54).

## v2.2 chunk (2026-12-27) — organize, diagnostics, encrypted backup, rules

NOT complete: the 213-row matrix is still not fully implemented; v2.2 is
an increment, not a final claim. Phone-only verification still pending.

Built: com.ali.icyng v2.2 (versionCode 5), minSdk 24, targetSdk 34.
- IcyNG-arm64-v8a.apk 43,874,163 bytes
  SHA-256 bbb238b4359bad1fd93093dabc709fc299353c646f5418dd23b0103f797a88c9
- IcyNG.apk (universal arm64-v8a+armeabi-v7a+x86_64+x86) 131,168,972 bytes
  SHA-256 c18f67014f635017ece7e6ecdf91dd136eb58f7045f863d7174b4465480561a9
- apksigner v2+v3 verified both; signer cert SHA-256 ce2767c0…a0b1c,
  identical to v1.1/v2.0/v2.1 (upgrades in place). aapt2 badging verified
  ABIs/min/target; zipalign OK.

In this chunk (real, wired):
- Servers organize: multi-field search, sort ping/name/protocol
  (pinned first), stats line (count/unsafe/fastest), duplicate/invalid
  cleanup with confirm dialog (pinned/protected never removed; unsafe
  counts as invalid and the dialog says so), plain TXT export that
  never includes protected raw links.
- Profile menu: rename, offline validate/lint, export formats
  (link / Xray JSON / sing-box / Clash-Mihomo / WireGuard .conf with
  loss notes), protect/unprotect toggle.
- Custom routing rules card: list, add domain rule (proxy/direct/
  block, validated), offline route tester (geo = core decides),
  anti-sanction + Iran-firewall presets, delete all.
- Diagnostics card (real measurements): DoH DNS lookup, TLS
  certificate inspection (protocol/cipher/subject/issuer/expiry days),
  NAT/STUN reflexive check, WARP trace (via tunnel when connected),
  staged DNS/TCP/TLS diagnosis of selected station + local addresses,
  download speed test via tunnel SOCKS when connected else labelled
  direct.
- Encrypted backup: AES-256-GCM + PBKDF2-HMAC-SHA256 (600k iterations,
  random salt/IV, expiry support in format) export/import of stations,
  subscriptions and rules via copy/paste; wrong password/tamper/expired
  rejected; merge keeps existing pinned/protected/ping.
- Key toolbox: UUID, password, REALITY X25519 pair, short ID (copy).
- Self-test card: synthetic parser check, station/unsafe counts,
  storage encryption status, real core version.
- Help: new diagnostics/backup/rules section. fa/en strings 390/390.

Tests: tests/run-tests.sh ALL PASSED — Security 18/18, Parser 13/13,
Protocols 39/39, Data 31/31, Routing 32/32, Aether 20/20, Scanner 19/19,
Engine 61/61, Update 25/25, Backup 55/55 (new), Diagnostics 63/63 (new),
Organize 66/66 (new), Theme 47/47, Language 27/27.
Secret scan clean; no TODO/FIXME in app source; permissions unchanged
(least-privilege set from v2.0 audit).

Remaining honest gaps: pinned manifest key (needs Ali's first signed
release), remaining matrix rows (parts of v2, most of v3 — e.g. new
protocol engines Mihomo/sing-box/TUIC/OpenVPN, TV/Wear, server wizards),
live connection/leak/speed/diagnostics/backup-restore/widget/tile/
notification/icon/language/theme verification on a real phone (A54).
