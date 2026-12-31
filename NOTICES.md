# Third-party notices — IcyNG

Canonical notices live in [NOTICE](NOTICE); full credits (author, repo,
license, how each project was used) are in [CREDITS.md](CREDITS.md).

- Xray-core (XTLS) — MPL-2.0 — https://github.com/XTLS/Xray-core
- AndroidLibXrayLite (patterniha fork) v26.12.30 — LGPL-3.0 wrapper /
  MPL-2.0 Xray-core — https://github.com/patterniha/AndroidLibXrayLite
  (libv2ray.aar used unmodified as a replaceable library; includes
  dialMode oob/ttl/Decoy222, MASQUE/WARP, WireGuard, finalmask)
- Aether v2.5.0 — AGPL-3.0 — https://github.com/CluvexStudio/Aether
  (bundled unmodified as libaether.so child process; corresponding
  source is available from the upstream repository at the same version)
- Psiphon tunnel core — GPL-3.0 — https://github.com/Psiphon-Labs/psiphon-tunnel-core
  (bundled unmodified as libpsiphon.so, as shipped inside the Aether
  tarball; channel attribution inherited from Aether defaults —
  private build only)
- geoip.dat / geosite.dat as bundled in libv2ray.aar (v2fly/XTLS data).
- sing-box v1.14.12 — GPL-3.0 — https://github.com/SagerNet/sing-box
  (official android release binary bundled unmodified as libsingbox.so
  child process for TUIC/NaiveProxy/AnyTLS/ShadowTLS; no official libbox
  AAR is published in the release assets, so the official per-ABI android
  binaries are used. Corresponding source is available from the upstream
  repository at the same version/tag v1.14.12)

- Vazirmatn font — SIL OFL 1.1 — https://github.com/rastikerdar/vazirmatn
  (Regular/Medium/Bold bundled in res/font, fa+en typography)

IcyNG's own code is GPL-3.0 (see LICENSE). App code and UI are original;
no code, UI, layouts, assets or texts copied from other projects.
Feature ideas only, credited in CREDITS.md.

## Bundled core SHA-256 (v2.0, recorded 2026-12-27)

```
0fe8b1443d95279971128b66e5973e4e1dc88e3a7f68bcd896006d9afe9d7309  libv2ray.aar (patterniha AndroidLibXrayLite v26.12.30)
116ba398d5fd83fd95732293a233ba5a5c25753620f1678ccbd096501cef72a1  arm64-v8a/libaether.so
b6921388b87109837f2ee60504de6854259ae4276a085e4922f300e15e20ebcc  arm64-v8a/libpsiphon.so
5848b79c6a691f088cd09989031ea5dce1108ab35f40ac6085d7ecbfe32530a6  armeabi-v7a/libaether.so
970015b85c363127e8b8380f8311847571837e188b3a82844fa28dc864598045  armeabi-v7a/libpsiphon.so
a58d55fbb3d0bf518783bc8705b14095a6596aeee13cecb14db17b0061bef6b0  x86_64/libaether.so
4b96a64c247eba012303dbe49a9661e9ecd9029aae26d28a8ca8d5ffb3aa612b  x86_64/libpsiphon.so
```

No x86 build of Aether/Psiphon exists upstream; on x86 those
engines report unavailable and Xray still works. sing-box ships official
android binaries for all four ABIs (arm64/arm/amd64/386), including x86.
No telemetry/analytics SDK is bundled.

## sing-box v1.14.12 SHA-256 (recorded 2026-12-27)

Official release tarballs (digest as published by GitHub for the
SagerNet/sing-box v1.14.12 release assets, verified before use):

```
21ecf9dd0530d0498bd1e1d18a348754c5ee94b3cd0cb0c902b6653e97f4a070  sing-box-1.14.12-android-arm64.tar.gz
132153a16cec9e1099d726c7cc48950d1a248cfde95415a7368836f78c6950ba  sing-box-1.14.12-android-arm.tar.gz
13c91f222d096c40540d4d1619c814fcbae03cbc1d11a762d814a52761f19bb9  sing-box-1.14.12-android-amd64.tar.gz
0a0cea290266ac68f27be0fdc10db1964fa4f5c029d3cb58a0be7340c18ac1da  sing-box-1.14.12-android-386.tar.gz
```

Bundled binaries (extracted unmodified from the tarballs above):

```
776fadc514ad93ebfef4ff2924ce5d6fb9cd62ae616495fcc31eb6f8d59b789e  arm64-v8a/libsingbox.so
12d9d78d079449057184bc6709bfa8bbb7d655dc0856c2c27ed9776281db2686  armeabi-v7a/libsingbox.so
b7e1b99ccb91629e8f6926215861c579b18d2451ed6b9ddd1fb896c803be6631  x86_64/libsingbox.so
6a286b12c21f417b91c76d239d1ad18bd4ca6df476486a798161ce0cfa9e20e5  x86/libsingbox.so
```

## ZXing core 3.5.3 (QR decoding and encoding)

Apache License 2.0. `app/libs/zxing-core.jar` is the unmodified
official Maven Central artifact `com.google.zxing:core:3.5.3`,
SHA-1 `ca1349214a356cd7958651b2d5a0e1f3811a9c4b` (as published by
Maven Central, verified before use), SHA-256
`8d8064c1636fdaef7189dd9055c7d59950a8940a12f2293956446ec3c109fd82`.
Used only to decode QR codes in the built-in scanner.
