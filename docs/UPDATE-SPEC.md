# Update behavior (current; basis v2.80)

- **App update**: fixed internal repository (no user repo field).
  Stable channel by default; pre-release channel is a user toggle.
  Pre-release tags MUST carry a suffix (`-beta`, `-rc`, `-alpha`,
  `-preview`) — the release feed cannot distinguish a plain-tag
  pre-release, so plain tags are treated as stable. Small updates
  are published as pre-releases with suffixed tags; the final
  update is a large stable release, versions in order.
- The updater selects the installed ABI/hardware variant asset,
  downloads in-app, verifies SHA-256 (release digest or signed
  SHA256SUMS), package, higher versionCode and same signer, then
  hands the verified APK to the system installer
  (REQUEST_INSTALL_PACKAGES, install-permission gate with the
  verified file kept for resume). It never installs silently.
- **Geo data update**: geoip/geosite (+cn-private) downloaded as a
  set, SHA-256 verified, required routing categories checked,
  installed transactionally, rollback to the bundled copy.
- **Cores** (Xray, sing-box, Aether, Psiphon) are bundled
  unmodified and update only with a new signed APK.
