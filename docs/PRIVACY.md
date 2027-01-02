# IcyNG Privacy Policy (draft for hosting)

Last updated: 2026-12-27

IcyNG is a VPN/proxy client. It connects to servers that you
configure (your own configs and subscriptions) and, when the
free-config feature is enabled (on by default), to free-config
sources on a schedule including after boot. IcyNG has no servers
of its own and the developer receives none of your traffic.

## Data stored on your device

- Your configs, subscriptions, routing rules and per-app choices are
  stored only on your device, encrypted with an Android Keystore key
  (AES-256-GCM) when the Keystore is available.
- App settings (language, appearance, toggles) are stored locally.
- Connection logs are kept in memory on the device, with secrets
  redacted, and are never uploaded.

## Data sent over the network

- Your traffic goes through the proxy/VPN server you selected. That
  server's operator can see the traffic metadata any VPN operator
  can see; choose servers you trust.
- Subscription URLs you add are fetched from the provider you chose.
- Optional checks you trigger (exit-IP check, update check, geo data
  update) contact the service shown in the app for that check.
- Free-config refresh (default on, can be disabled) fetches public
  config lists on a schedule, including after boot.
- No analytics, advertising, tracking, or crash-reporting SDKs are
  included. No personal data is collected or shared by the developer.

## Permissions

- Internet and network state: to connect to your servers.
- Foreground service: to keep the VPN tunnel running with a visible
  notification.
- Notifications: to show connection status and the stop action.
- Camera: QR import only, requested at runtime on tap.
- Boot completed: connect-after-boot toggle only.
- No install-packages permission: update is notify-only and
  opens the release page in the browser.

## Your control

Delete configs/subscriptions in the app at any time, or uninstall the
app to remove all local data. Encrypted backups you export are
protected by a password you choose; keep it safe.

## Contact

Use the support contact listed on the store page / project page.
Do not send real configs, subscriptions, or secrets in support
messages; use synthetic examples.
