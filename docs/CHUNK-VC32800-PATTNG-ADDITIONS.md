# vc32800 — PattNG-only additions (2026-12-31)

> SUPERSEDED in part by the vc32800 lags pass (Ali: fix the
> lags): Tor/lyrebird now executes as a standalone `tor://`
> child-process engine (tor-android 0.4.9.18.1 pinned,
> lyrebird 0.10.2 self-built), SDK is compileSdk 37.1 /
> targetSdk 37 / minSdk 29 with QUERY_ALL_PACKAGES (10
> permissions) and AGP 9.5.3 / Gradle 9.9.4 / Kotlin 2.5.0,
> strings are 16x888, and ZXing 3.6.0 is pinned. Separate
> v2fly remains not added (not proven in PattNG P88).
> Aether-profile tor_pt and root stay fail-closed. The
> historical text below records the earlier integration
> decisions as they were made.

Basis: vc32700 source `1e31ee4f…` (five removals intact:
sing-box, TUIC/Naive/AnyTLS/ShadowTLS, standalone Psiphon,
Clash YAML import, FLAG_SECURE — none restored). Original
implementation only; no PattNG code/UI/data/keys copied.
No version/APK presented; versionCode 32800 in source only.
Phone 0/870, ledger 820+50 and QA306 open, not final/published,
Windows stopped.

## The six inventory items

1. **Hev TUN — implemented.** Pinned official
   hev-socks5-tunnel 2.21.0 Android AAR (MIT), SHA-256
   `1bbdf035cf1185bcff63a3c8396b4949cff8cf385023d3f4d16dff786902ad34`,
   fetched/verified by fetch-cores.sh, required by
   build-manual.sh, Gradle verifyNativeLibs, check-native.py
   and check-apk.py on all four ABIs. 64-bit .so measured
   PT_LOAD p_align=0x4000 on the pinned AAR. Settings: Hev TUN
   toggle (default off; core-managed TUN stays the proven
   path), log level, TCP/UDP timeouts. Wiring: TUN fd → hev →
   authenticated loopback SOCKS inbound (TCP + UDP ASSOCIATE,
   pipeline handshake); core config carries no tun-in in Hev
   mode (normal and custom/Serverless/MITM paths). Missing
   library or refused start = explicit NR error, no silent
   fallback. Hev config file is private (session loopback
   password). Phone proof still required.
2. **Non-DNS UDP engine hop — implemented in code.** The
   service no longer forces socksUdp=false for the Aether/
   Psiphon engine hop; UDP rides the authenticated
   EngineSocksGateway UDP ASSOCIATE relay to the engine, and
   Hev dials UDP through socks-in. The user's SOCKS UDP
   setting still decides; off keeps the fail-fast UDP block
   rule. Real UDP traffic on a phone is still unproven.
3. **Root mode — gated, decision needed.** Prior project
   decision is no-Root. Settings Mode card states this
   honestly; no root execution was added and current security
   was not weakened. Adding Root needs Ali's fresh decision.
4. **Share VPN with LAN — reference-form row added.** Mode
   card row bound to the same lanShare key as the Core card;
   LAN SOCKS/HTTP inbounds stay authenticated-only
   (username+password required, validate() rejects empty),
   never an open LAN proxy. Phone proof still required.
5. **allowInsecure — working via TOFU pin capture.** Current
   Xray removed allowInsecure. Under recorded per-profile
   explicit consent only, the first connect captures the peer
   DER certificate SHA-256 over a protected direct TLS
   handshake (no app data sent), stores it per profile
   (never in backup/export, cleared with consent/delete),
   and emits pinnedPeerCertSha256 from then on; a later
   certificate change fails in the core. No consent, imported
   link/file, Reality, Hysteria2, custom or Aether profiles:
   no capture, explicit failure as before. Phone proof still
   required.
6. **Settings parity — mapped, P88 unverified.** See
   docs/PATTNG-PARITY-VC32800.md. The P88 feature list is not
   in the workspace, so P88-specific parity remains
   unverified and nothing was guessed.

ali pc checklist counts relayed by the main account (17
PattNG-only, 16 not-synonymous, 7 unverified in P88, keep
vc32700 additions) are covered as far as inventory evidence
allows; the checklist file itself had not arrived here and
its items were not invented. vc32700 additions kept:
Serverless, MITM, free configs, speed test, 8 themes,
4 widgets, font, help, in-app update, encrypted
storage/backup. Weaker-security items were not added
blindly: Root gated, LAN authenticated-only, allowInsecure
consent+pin only.

Open: phone 0/870 (Hev TUN, UDP, LAN share, pin capture,
upgrade/data preservation, Psiphon exit in chosen country,
QR/RTL/dynamic color), ledger 820+50, QA306, 16KB expected
bad=2 libpsiphon only (Hev measured 0x4000; not re-measured
end-to-end in this source-only chunk), unauthenticated
upstream SOCKS behind the gateway, 26 vc32600 defects
untouched, Root decision, P88 list.

## th floor parity + items 11/12 integration (same tree)

Reviewed (not blind-applied) th floor patches
`95f6e536…` (parity) and `ab110e0e…` (items 11/12), both
re-hashed exact. Taken: TV banner/leanback/touchscreen-
optional, icyng://install deep-link (https validated,
preview/confirm import, never auto-import), Tasker plugin
(now token-gated: user-enabled token stored encrypted,
constant-time compare, no token = reject; signature
permission impossible for a foreign plugin host), WebDAV
encrypted backup with real UI hook in the backup card
(upload envelope only; download decrypt+preview+confirm),
h2/xdrive transports + leastLoad balancer feeding, item 11
notify-only update (REQUEST_INSTALL_PACKAGES removed,
installer/pending-APK code removed, check+notify linking to
official releases, 1-minute retry loop removed, dead update
keys removed from all 16 languages, labels fixed in 15
languages), item 12 permissions (CHANGE_NETWORK_STATE and
ACCESS_LOCAL_NETWORK added; ACCESS_LOCAL_NETWORK requested
at runtime only when LAN share is enabled, denial turns it
back off), wrapper distributionSha256Sum pinned for Gradle
8.11.1, 14+3 new string keys translated into all 16
languages (885 keys identical).
Rejected with reasons: TorHevRoot/Tor PT + root commands
(prior Tor/no-Root decisions; hev already real), th
allowInsecure emit (weaker, current core rejects it; TOFU
pin capture kept), QUERY_ALL_PACKAGES (Play-restricted,
unneeded; launcher queries kept), minSdk 29 / compile+
target 37 / AGP 9.5.3 / Gradle 9.9.4 (not evidenced in
workspace, unverified toolchain, would break minSdk),
bqi/ps incomplete languages (not shipped incomplete;
vi/az/bn not added), ZXing 3.6.0 (hash not verifiable here;
pinned 3.5.3 stays). Ali android package share file had
not arrived here; its scope (SDK, permissions, TV,
deep-link, Tasker, shortcuts, ZXing, build tools,
lyrebird/hev) is covered above from evidenced scope;
shortcuts already existed. Five removals held.

## Ping + full-parity delta (same tree)

Scope clarification applied: except the IcyNG additions
(Serverless, MITM, free configs, speed test, internal kill
switch, encrypted storage/backup, 8 themes, 4 widgets,
font/start guide, 16 languages) everything else PattNG-like
(original implementation), five removals still removed,
security preserved. Reviewed th ping patch `90098aee…`,
full-parity patch `bdd1deaa…`, supplement `21a8cf38…`,
package list `dc0851ea…`, QA `9b860088…` (all re-hashed
exact). Taken: real-delay + TCPing separate labels/results,
TCPing 1000ms public-only with precheck (-2 fallback to core
probe, never fake -1; chain/KCP/private/ALPN-h3 exemptions),
real-delay test-all concurrency configurable default 16
(clamp 1..128, TCP 2x cap 256) covering
Aether/Serverless/MITM/custom/HY2/WG/MASQUE via measure(),
generation guard + pingBusy held until workers end, real
cancellation (socket close, cancelled results never merged),
Aether real-delay serialized + profile-bound (live session
only for same profile, else honest -1; temporary engines
never parallel), Aether edge TCPing to saved scanned
endpoint (no endpoint = honest N/A), tor_pt parse/preserve
with fail-closed named error (no lyrebird binary, Tor
feature unverified), rootMode/taskerEnabled toggles with
fail-closed root gate (no su probe hang), Tasker opt-in +
token, WebDAV blank password keeps stored password,
socks4 explicit connect error, stealth->verified alias,
mux reuse. Rejected: TorHevRoot execution wiring that
blocked the real hev path (hev proceeds; root/Tor gated
named errors), QA items removing backup preview/merge or
staged diagnostics (data-safety/error honesty kept;
conflict stated), cleartext/user-CA/allowBackup weakening
(not added). Phone 0/870.

## Display/connect + cores round (th display patch cd2a3e69,
report dcb7a4d4; ag fz cores fca5f306/c42ec94b; ali pc
display QA 173a91a2; roadmap 381cd7c0, all-parts be80e574/
dc6944b9 compared, neither silently substituted)

Taken from th display/connect (reviewed, adapted): proxy-only
no VPN permission, per-app reconnect + menus, chain/balancer/
Aether route display, fresh Aether defaults wg/balanced/v4 +
wg-over-masque selector, fresh-install defaults, profile card
share/edit/delete, rule editor in-place/up/down/locked,
subscription URL+Enabled, log search/share, profile up/down +
manual sort option, WG/HY2 fields, Aether connecting text,
ping progress on home, hysteria:// v1 parse/preserve with
explicit connect error, v2rayn:// subscription items,
v2rayng://+icyng:// install deep-links with HTTPS preview/
confirm, subscription enabled+regex filters fail-closed,
ECH outbound, custom outbound JSON validation, policy-group
profiles, routing process/protocol/locked + preset
import/export, user assets HTTPS atomic install, Aether
real-delay serialized/profile-bound with non-claiming temp
engine, Aether edge TCPing pinned host:443, Tor PT selector
round-trip + artifact-derived capability gate (fail-closed
named error until lyrebird + verified wiring), WebDAV
editedConfig blank-keeps-stored. New keeper tests
DisplayConnectTest, ProtocolFeatureSliceTest,
SupplementGapsTest (TorHevRoot parts replaced with this
tree's own gate checks, stated).
Rejected: TorHevRoot root su-probe wiring (root stays
fail-closed ROOT_EXECUTION_NOT_WIRED, no hang-risk probe;
real hev path unblocked), Tor execution without pinned
lyrebird/verified Aether tor feature.
Taken from ag fz cores: ZXing 3.6.0 official Maven artifact
pinned 79f35edd (jar replaced, fetch-cores/NOTICES/CREDITS/
DEPENDENCIES/SBOM updated). Rejected as duplicative/
unverified for this tree: HevEngine/TorEngine/V2flyEngine
parallel engines (this tree already has HevTun real path,
Tor fail-closed gate, patterniha Xray core), hev-classes.jar
shape (hev AAR path kept), their MANIFEST. Five removals do
not return; ten additions kept. Phone 0/870.
