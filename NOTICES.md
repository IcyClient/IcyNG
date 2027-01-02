# Third-party notices — IcyNG

Canonical notices live in [NOTICE.md](NOTICE.md); full credits (author, repo,
license, how each project was used) are in [CREDITS.md](CREDITS.md).

- Xray-core (XTLS) — MPL-2.0 — https://github.com/XTLS/Xray-core
- AndroidLibXrayLite (patterniha fork) v26.12.30 — LGPL-3.0 wrapper /
  MPL-2.0 Xray-core — https://github.com/patterniha/AndroidLibXrayLite
  (libv2ray.aar used unmodified as a replaceable library; includes
  dialMode oob/ttl/Decoy222, MASQUE/WARP, WireGuard, finalmask)
- Aether v2.5.0 — AGPL-3.0 — https://github.com/CluvexStudio/Aether
  (bundled unmodified as libaether.so child process; corresponding
  source is available from the upstream repository at the same version)
- Psiphon tunnel core — GPL-3.0 — https://github.com/CluvexStudio/psiphon-tunnel-core
  (self-built relink of pinned commit
  83aa73b9b982e7421e00117f5b0c5aceb5dda452 by
  tools/build-psiphon-16kb.sh with -Wl,-z,max-page-size=16384,
  shipped as libpsiphon.so; the Aether-tarball binary is not
  shipped because it is not 16KB-aligned. Corresponding source is
  the pinned commit in the fork above; channel attribution
  inherited from Aether defaults — private build only)
- geoip.dat / geosite.dat as bundled in libv2ray.aar (v2fly/XTLS data).
- Hysteria v1.3.5 client (hysteria:// engine) — MIT —
  https://github.com/HyNetworks/hysteria (built from pinned
  official source, commit
  57c5164854d6cfe00bead730cce731da2babe406, WITHOUT the gpl
  build tag, by tools/build-hysteria1.sh; upstream publishes
  no Android binary for v1)
- icybindshim (libicybindshim.so) — IcyNG's own loopback-to-Unix
  bind shim (tools/native/icybindshim.c, built by
  tools/build-bindshim.sh), GPL-3.0 like the app; required
  wherever Aether/Psiphon/Hysteria v1 run, hash-pinned below.
- hev-socks5-tunnel 2.21.0 — MIT — https://github.com/heiher/hev-socks5-tunnel
  (official prebuilt Android AAR used unmodified, SHA-256
  1bbdf035cf1185bcff63a3c8396b4949cff8cf385023d3f4d16dff786902ad34;
  optional Hev TUN front-end, vc32800)
- Vazirmatn font — SIL OFL 1.1 — https://github.com/rastikerdar/vazirmatn
  (Regular/Bold bundled in res/font, fa+en typography)

IcyNG's own code is GPL-3.0 (see LICENSE.md). Xray
outbound/inbound/routing/DNS wiring behavior in XrayConfig.kt was
adapted from PattNG (GPL-3.0) and integrated with IcyNG's security,
Serverless/MITM, hev TUN and feature-removal rules; the corresponding
source is this tree under GPL-3.0. No PattNG UI, graphics, assets,
keys, user data or Psiphon server list was copied. No code/UI/assets
copied from the WhiteDNS suite, ZedSecure, ArasClient, Hiddify or
parsa222's projects.

## Bundled core SHA-256 (v2.0, recorded 2026-12-27)

libaether.so hashes below are the pinned Aether v2.5.0 tarball
extractions. libpsiphon.so is NOT the tarball binary: it is the
self-built relink above, and its shipped SHA-256 values are the
EXPECTED_PSIPHON_SHA256 pins in fetch-cores.sh (recorded here
after the first real build). The libpsiphon.so hashes in the
block below are the tarball values, labelled not shipped.

```
0fe8b1443d95279971128b66e5973e4e1dc88e3a7f68bcd896006d9afe9d7309  libv2ray.aar (patterniha AndroidLibXrayLite v26.12.30)
116ba398d5fd83fd95732293a233ba5a5c25753620f1678ccbd096501cef72a1  arm64-v8a/libaether.so
b6921388b87109837f2ee60504de6854259ae4276a085e4922f300e15e20ebcc  arm64-v8a/libpsiphon.so (tarball, not shipped)
5848b79c6a691f088cd09989031ea5dce1108ab35f40ac6085d7ecbfe32530a6  armeabi-v7a/libaether.so
970015b85c363127e8b8380f8311847571837e188b3a82844fa28dc864598045  armeabi-v7a/libpsiphon.so (tarball, not shipped)
a58d55fbb3d0bf518783bc8705b14095a6596aeee13cecb14db17b0061bef6b0  x86_64/libaether.so
4b96a64c247eba012303dbe49a9661e9ecd9029aae26d28a8ca8d5ffb3aa612b  x86_64/libpsiphon.so (tarball, not shipped)
```

Hysteria v1 SHA-256 (built from pinned source + unix-socks
patch, pinned v1.3.5 source commit
57c5164854d6cfe00bead730cce731da2babe406; identical values in
fetch-cores.sh HY1_SHA256_*, app/build.gradle jniPins and
app/src/main/jniLibs/hysteria1-SHA256SUMS):

```
ec3e1e20b965f6307f1ca15f878655f93685208b6885553480332c5139cb5217  arm64-v8a/libhysteria1.so
f3e40f67abcbc23f12f065d80519466e6f0a1281327a96b587a89ae207cd0493  armeabi-v7a/libhysteria1.so
6d39ea1b2357610c3e961d8aa535c8258d418b8bdd308f6c71383f0cafaba403  x86_64/libhysteria1.so
```

Shipped self-built SHA-256 (identical in fetch-cores.sh
EXPECTED_*_SHA256, app/build.gradle jniPins and the
*-SHA256SUMS files in app/src/main/jniLibs/):

```
8363b11afdc909cbf82c128412c6d01a07cc84ca70a0f9f9eb50154de72b41f0  arm64-v8a/libpsiphon.so
1108ad78addc895aaa822d933b341c32f26bc1c0cc0f767d2f09ae80337dfcb1  armeabi-v7a/libpsiphon.so
c81ccd01a68f17441e5d64ece82c9e9d30b2e3c23998ed941d6784d89a091bf9  x86_64/libpsiphon.so
945e8b1b721671dd94d7257dab6bc20812d6360987e71a883635567743618ef4  arm64-v8a/libicybindshim.so
f9b39122a68adeee6718180c235f40594c46bc350bd7e8d77f917381f16308c5  armeabi-v7a/libicybindshim.so
16ca9bc6a7da54fc7635ac63de114515cf79349e88f901494a31d71dbdab92a8  x86_64/libicybindshim.so
```

Canonical native set (fetch-cores, build-manual, check-native,
check-apk, Gradle verifyNativeLibs and generate-sbom all agree):
arm64-v8a/armeabi-v7a/x86_64 jniLibs required = libaether.so,
libpsiphon.so, libhysteria1.so,
libicybindshim.so; libgojni.so + libhev-socks5-tunnel.so come
from the AARs on all four ABIs; x86 ships no jniLibs .so;

No x86 build of Aether/Psiphon/Hysteria1 ships;
on x86 those engines report unavailable and Xray/hev still
work (x86 ships libgojni + libhev-socks5-tunnel only). sing-box was removed in vc32700 and is no longer
bundled on any ABI. No telemetry/analytics SDK is bundled.

## ZXing core 3.6.0 (QR decoding and encoding)

Apache License 2.0. `app/libs/zxing-core.jar` is the unmodified
official Maven Central artifact `com.google.zxing:core:3.6.0`,
SHA-1 `ca1349214a356cd7958651b2d5a0e1f3811a9c4b` (as published by
Maven Central, verified before use), SHA-256
`79f35eddfe9d72b3a0c84324a712d6fd4c14263e34cff15cb2ab1f3fad6e5392`.
Used only to decode QR codes in the built-in scanner.

## Psiphon bootstrap server entries

`app/src/main/assets/psiphon/server-entries.txt` (1,124,925
bytes, SHA-256
`9416c6b5a6cf0280d67da55b31843ad652f3bf3810a8d4786558470f7cc7f1f1`,
418 entries) is the data payload of Psiphon's own public
bootstrap list at
https://s3.amazonaws.com/psiphon/web/mjr4-p23r-puwl/server_list_compressed
(compressed SHA-256
`32d932c6b48ee000849dd5ddc7c4222ac44ea98ca60057057697b1d9a114a579`,
fetched 2027-01-01). License/provenance: Psiphon public bootstrap server list (signed AuthenticatedDataPackage, RSA-SHA256 signature verified against the Psiphon RemoteServerListSignaturePublicKey embedded in libaether).
The independent pin is tools/psiphon-entries.provenance.json.
