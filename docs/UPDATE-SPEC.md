# Update behavior (current; v3.04 / vc32900)

- **App update**: fixed repository https://github.com/IcyClient/IcyNG
  (no user repo field).
  Stable channel by default; pre-release channel is a user toggle.
  Pre-release tags MUST carry a suffix (`-beta`, `-rc`, `-alpha`,
  `-preview`) — the release feed cannot distinguish a plain-tag
  pre-release, so plain tags are treated as stable. Small updates
  are published as pre-releases with suffixed tags; the final
  update is a large stable release, versions in order.
- Notify-only (item 11, PattNG-style): the app checks on the
  configured interval (default 24h), shows a banner/system
  notification, and tapping opens the official release page in
  the browser. There is no in-app APK download, no installer
  handoff, and no REQUEST_INSTALL_PACKAGES permission. Legacy
  pending-APK records/files are only cleaned up; user data and
  settings are preserved. The release SHA-256 digest, when
  provided, is shown for manual verification.
- **Geo data update**: geoip/geosite (+cn-private) downloaded as a
  set, SHA-256 verified, required routing categories checked,
  installed transactionally, rollback to the bundled copy.
- **Cores** (Xray, Aether, Psiphon inside Aether, Tor/lyrebird,
  hev) are bundled pinned and update only with a new signed
  APK. sing-box was removed in vc32700 and is not bundled or
  updated.
