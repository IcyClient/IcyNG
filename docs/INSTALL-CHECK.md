# Install / signature check (owner: same signature, no uninstall)

- Internal builds ship signed+unsigned pairs per ABI. Only the
  signed APK installs; unsigned files are for re-signing/inspection.
- One signing identity for every user-facing build, forever:
  the key that signed the previous GitHub release must sign
  this one, or update install fails with signature mismatch
  and the user is forced to uninstall. Lane-internal signed
  builds use cert SHA-256
  a671abbb8441a028c13ee3a548f6696408da4ae60f2b03800680b23b96fa1007
  (all ABIs identical). If the release key differs from the
  lane key, GitHub builds cannot update lane builds: deliver
  to the owner only the release-signed file so the installed
  signature never changes.
- Before upload, for EACH final APK run:
  apksigner verify --print-certs <apk>
  and confirm exit 0 and the SAME certificate SHA-256 as the
  previous release. Also aapt2 dump badging: versionCode must
  be higher than the previous release
  (current internal build: 3.04 = versionCode 30400).
- ABI: arm64-v8a for 64-bit ARM phones, armeabi-v7a for
  32-bit ARM, x86_64/x86 emulators, plain IcyNG-v<version>.apk is
  universal. The in-app updater now detects the installed
  variant + device hardware ABIs and offers that same variant.
