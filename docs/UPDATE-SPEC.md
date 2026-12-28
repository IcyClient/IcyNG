# Update behavior (v2.8)

Simple, upstream-style only:

- **App update check**: a minor check inside the About card. The user
  sets a GitHub repo (`owner/name`) and taps check; the app fetches
  the latest release, compares versions, and after confirmation opens
  the APK asset in the browser. The app never downloads or installs
  APKs itself and holds no install-packages permission. There are no
  channels, manifests, skip/remind state, banners, or a separate
  engines/update page.
- **Geo data update**: geoip/geosite **data files only** (never
  executable code), downloaded as a pair, verified against the
  publisher SHA-256, installed atomically, with rollback to the
  bundled copy. On any failure nothing changes.
- **Cores** (Xray, sing-box, Aether, Psiphon) are bundled
  unmodified and update only with a new signed APK.
