# Google Play / Play Protect readiness (IcyNG)

Honest status: the app-side causes that can be fixed in code are fixed
below. Play Protect's scan / "developer not seen before" prompt for a
sideloaded APK cannot be removed by code; it goes away only through
Google's own trust path (Play distribution and/or Android developer
verification + signing-certificate reputation). No bypass, obfuscation
trick, or hiding is used, and none will be added.

## Recorded scan result (v2.12, 2026-12-27)

Ali installed v2.12 on a real phone: Google Play Protect asked to scan
the app at install time, **found nothing, and allowed the install**.
That is the expected state for a correctly signed, minimal-permission
sideloaded app from a developer Google has not verified yet: the scan
is a reputation check, not a malware finding. Each clean scan of the
same signing certificate builds that reputation; changing the key
would reset it, so the key must never change.

## Fixed in the app

- targetSdk 36, compileSdk 36, minSdk 24 (v2.13). Edge-to-edge insets
  handled; light/dark system-bar icons via WindowInsetsController;
  predictive back enabled (`enableOnBackInvokedCallback`), no
  `onBackPressed` override to break.
- Exactly six permissions, each required and audited:
  - `INTERNET` — proxy/VPN traffic to user-configured servers.
  - `ACCESS_NETWORK_STATE` — default-network callback so the VPN
    reacts to Wi-Fi/data switches instead of flapping.
  - `FOREGROUND_SERVICE` + `FOREGROUND_SERVICE_SPECIAL_USE` — the VPN
    tunnel service (subtype declared in the manifest).
  - `POST_NOTIFICATIONS` — the persistent VPN status notification.
  - `CAMERA` — QR-code config import only; requested at runtime when
    the user taps "Import from QR code", never at startup;
    `uses-feature camera required=false` so camera-less devices can
    still install.
  - Nothing else: no `REQUEST_INSTALL_PACKAGES`, `QUERY_ALL_PACKAGES`,
    location, contacts, SMS, microphone, storage, accessibility, or
    device-admin. `RECEIVE_BOOT_COMPLETED` was removed earlier;
    subscription alarms re-arm on app open.
- No in-app APK download/install, no DexClassLoader, no WebView/JS
  bridge, no downloaded executable code. Geo files are data (`.dat`)
  verified by SHA-256 before use. Update check only opens the release
  page in the browser.
- Native engines ship inside the APK (pinned official builds, hashes
  in NOTICES.md) and run from the app's native library directory.
- `usesCleartextTraffic=false` + networkSecurityConfig (system CAs
  only), `allowBackup=false`, `debuggable=false`, minimal exported
  components, VPN service not exported, widget toggle receiver not
  exported, `autoConnect` intent extra honoured only while VPN
  consent is still missing (system consent dialog still gates it).
- Release signing: one stable maintainer key (CN=IcyNG), the same key
  for every release so updates install in place and Play Protect
  reputation accumulates on one certificate. The keystore and its
  password live outside the source tree and are never shared.

## Android developer verification (prepared, NOT submitted)

Google now requires apps on certified Android devices to be
registered to a verified developer: enforcement began 2026-09-30 in
Brazil, Indonesia, Singapore and Thailand for participating stores,
with global rollout planned from 2027. Registering is the legitimate
path that removes the unknown-developer prompt; it needs Ali's own
identity and decision, so nothing has been registered or submitted.

Checklist for Ali / the main account when he approves:

1. Create the developer account (Play Console, or the Android
   Developer Console for distribution outside Play). One-time
   USD 25 fee for full distribution; a free limited-distribution
   account (up to 20 devices, no ID check) exists for testing.
2. Verify identity (government ID for an individual; D-U-N-S number
   for an organisation).
3. Register package name `com.ali.icyng` together with the existing
   CN=IcyNG signing certificate (public cert SHA-256
   `a671abbb8441a028c13ee3a548f6696408da4ae60f2b03800680b23b96fa1007`).
   Keep signing every release with that same key; if Play App Signing
   is used, this key becomes the upload key.
4. For a Play listing additionally: upload an Android App Bundle
   (.aab, built with Gradle/AGP `bundleRelease` where Google Maven is
   reachable; the manual build here produces signed APKs), host the
   privacy policy (draft: docs/PRIVACY.md) at a public URL, complete
   the data-safety form, VPN declaration, foreground-service
   declaration, store listing (fa/en), content rating, and closed
   testing track if required for the account type.

Draft declaration answers (truthful, ready to paste):

- Data safety: no data collected or shared by the developer; user
  configs/subscriptions stay on-device; traffic goes only to servers
  the user configured.
- VPN declaration: VpnService is used only to route traffic through
  user-configured proxy servers; no traffic is collected, sold, or
  redirected to the developer.
- Foreground service: type specialUse, subtype "VPN tunnel for
  user-configured proxy servers" (already in the manifest); a demo
  video may be requested.
- Ads: none. Target audience: general/adult per questionnaire.

## Known blocker to resolve before Play submission

16 KB page-size support: Play requires apps targeting Android 15+
to support 16 KB memory pages. Checked 2026-12-27 (arm64 ELF LOAD
alignment): `libgojni.so` and `libaether.so` are 0x4000 (16 KB)
aligned; `libpsiphon.so` and `libsingbox.so` are only 0x1000 (4 KB)
aligned in their pinned official builds. Those two engines need
upstream builds linked with 16 KB alignment (or a verified relink)
before a Play release will pass. This cannot be fixed by repackaging;
do not strip/relink third-party binaries without verifying the
result. The APK itself is zipaligned with `zipalign -P 16`. Sideloaded
installs are unaffected on 4 KB-page devices.

## What Play Protect may still do

Until the developer is verified (and/or the app is distributed
through Play) and the signing certificate has reputation, sideloaded
installs may still offer/ask for a scan. That is Google's decision,
not an app defect, and it must not be circumvented. Users should
verify the published SHA-256 of each release APK. The v2.12 scan on
Ali's phone was clean and the install was allowed.
