# Security Policy

## Reporting a vulnerability

Please report security issues privately via GitHub Security Advisories
("Report a vulnerability" on the Security tab) instead of a public
issue. Include the app version, Android version and steps to reproduce.
Do **not** include your real configs, subscriptions or server details —
use synthetic examples.

## Scope notes

- IcyNG embeds no configs/subscriptions; user configs stay on-device.
- Certificate pinning (e.g. Hysteria2 `pinSHA256`) is never bypassed.
- Release APKs are signed with the maintainer's key; verify the SHA-256
  published with each release before installing.

## Supported versions

Only the latest published release is supported with security fixes.
Pre-releases are test builds and are not final.

## Response timeline

Acknowledgement within 7 days, triage within 14 days. If GitHub
Security Advisories is unavailable, contact the maintainer via the
Telegram channel listed in the app (t.me/IcyClient) without sending
any real config or secret.

Cleartext note: networkSecurityConfig covers the platform HTTP stack only; raw sockets and native cores are outside it, and an explicitly allowed http:// subscription travels cleartext.
