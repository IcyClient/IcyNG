# Free-config sources — verification record

Checked 2026-12-27 by the Android lane; next review by 2027-01-27. A source is only offered in the app after its
activity, update cadence and license are verified. Free servers are
untrusted: whoever runs one can see traffic passing through it.
The app never adds a free config to the user's list automatically;
fetching only refreshes a separate cache.

## Enabled in the app (user-selectable)

| Source | License | Updates | Default |
|---|---|---|---|
| patterniha/Free-Configs | MIT | every 24 hours (54 configs at check time) | on |
| barry-far/V2ray-config | MIT | every 15 minutes | off |
| itsyebekhe/PSG | MIT | every 6 hours | off |

## Checked and NOT offered

- mahsanet/MahsaFreeConfig — active, but no license file.
- Pawdroid/Free-servers — active, but no license file.
- Epodonios/v2ray-configs — repository returned 404 at check time.

## Official patterniha full-config subscriptions

- MITM-DomainFronting (GPL-3.0): fragA / fragB / oob full Xray
  configs; needs a personal mycert.crt/mycert.key generated inside
  the app (private key never leaves the app) and the .crt installed
  as a user CA. Android: browsers only.
- Serverless-for-Iran (GPL-3.0): fragA / fragB / oob; needs
  patterniha Xray-core >= 26.11.23 (bundled core is 26.12.30),
  local port 10808, updated geo files, IPv6 on, Private DNS /
  secure DNS off. Ping tests are not a criterion.
