# vc32800 QA lagging items — patch chunk

Basis: vc32800 source `4b88f893966a9fb8d11649e3c54b3187eeeeb3b3c2608a1cb71e8c79a3e3868c`.
Scope (testing/quality share): shortcuts, raw logcat, update download-code
removal, gool, IPv6, Bypass LAN. Five deleted items do not return, ten
extras remain, nothing copied from PattNG. No version/APK presented;
phone evidence still required for every item below.

- Shortcuts: static start/stop/switch/scanner shortcuts
  (`res/xml/shortcuts.xml`, 4 new string keys in all 16 languages,
  885 -> 889 keys) wired in `MainActivity.handleShortcut` from both
  onCreate and onNewIntent. Start passes the system VPN consent gate
  inside toggleConnect; switch selects the next connectable profile,
  persists it, and reconnects when a session was live.
- Raw logcat: explicit raw mode in the log sheet reads this app's own
  process logcat (`logcat -d -t 3000 --pid=<own>`, bounded 512 KB) on a
  worker thread; search/filter, refresh and clear (`logcat -c`) work in
  raw mode. Default copy and share-file paths stay sanitized; raw copy
  only in explicit raw mode.
- Update notify-only: the dialog/card now open the release page
  (`Updater.releasePageUrl`), never an asset download URL.
  `openUpdateDownload` and the `update_download` string are gone
  (renamed `update_open_release_page`, all 16 languages).
  `Updater.download`/`downloadProgressSheet` remain for geo/asset
  downloads only, which is their remaining caller set.
- gool: PattNG meaning at the user/link boundary — gool =
  WARP-in-WARP, wg-over-masque separate. Editor labels fixed and the
  duplicate wg-over-masque selector entry removed. Link import/export
  translates (`protocolFromLink`/`protocolToLink`); internal stored
  names are unchanged, so stored profiles keep their meaning.
  Note: links exported by older builds with `protocol=gool` meant
  WG-over-MASQUE and now import as WARP-in-WARP (PattNG meaning wins).
- IPv6: REJECTED in vc32900 integration review. The patch made the
  ipv6 switch remove TUN IPv6 address/routes (PattNG meaning), which
  would silently leak IPv6 for existing ipv6-off users. The leak
  guard stays: IPv6 always routed into TUN, ipv6 pref = DNS strategy.
  Bypass-LAN v6 route narrowing (2000::/3) was kept, and the public
  v4 complement was corrected 240.0.0.0/4 -> 224.0.0.0/3 (multicast
  stays in TUN; verified complement of 10/8+172.16/12+192.168/16).
- Bypass LAN: LAN ranges (10/8, 172.16/12, 192.168/16) are excluded
  from the TUN routes themselves (public-route complement list;
  IPv6 `2000::/3`), so router/NAS/printer/local DNS stay reachable.
  The core direct rule remains for proxy-only/LAN clients.

Guard: `tests/QaLaggingFixTest.kt` (synthetic; not run on this side —
no JVM/Android toolchain here). MANIFEST.sha256 regenerated.

Still open from the vc32800 QA file, not in this chunk (other shares /
blockers): SDK 37.1/min29 + QUERY_ALL_PACKAGES + custom permissions,
root/Tor/Hysteria v1 execution, proxychain independent profile, preset
exact meaning, staged diagnosis + backup preview/merge (closed-list
conflict), retained removed profiles visible, typed-outbound JSON,
16KB libpsiphon, exact P88, phone evidence.
