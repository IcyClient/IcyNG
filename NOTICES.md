# Third-party notices — IcyNG

Canonical notices live in [NOTICE](NOTICE); full credits (author, repo,
license, how each project was used) are in [CREDITS.md](CREDITS.md).

- Xray-core (XTLS) — MPL-2.0 — https://github.com/XTLS/Xray-core
- AndroidLibXrayLite (patterniha fork) v26.12.27 — LGPL-3.0 wrapper /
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
- sing-box v1.14.11 — GPL-3.0 — https://github.com/SagerNet/sing-box
  (official android release binary bundled unmodified as libsingbox.so
  child process for TUIC/NaiveProxy/AnyTLS/ShadowTLS; no official libbox
  AAR is published in the release assets, so the official per-ABI android
  binaries are used. Corresponding source is available from the upstream
  repository at the same version/tag v1.14.11)

- Vazirmatn font — SIL OFL 1.1 — https://github.com/rastikerdar/vazirmatn
  (Regular/Medium/Bold bundled in res/font, fa+en typography)

IcyNG's own code is GPL-3.0 (see LICENSE). App code and UI are original;
no code/UI/assets copied from PattNG, the WhiteDNS suite, ZedSecure,
ArasClient, Hiddify or parsa222's projects. Feature ideas only, per
FEATURE-MATRIX.md and CREDITS.md.

## Bundled core SHA-256 (v2.0, recorded 2026-12-27)

```
b3de4fd0ba66d2d4a0cff38cb9cf3e2e4a4bafd372106be0cc04d4bf1b7826b8  libv2ray.aar (patterniha AndroidLibXrayLite v26.12.27)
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

## sing-box v1.14.11 SHA-256 (recorded 2026-12-27)

Official release tarballs (digest as published by GitHub for the
SagerNet/sing-box v1.14.11 release assets, verified before use):

```
04aa5868820357d39117ae30ac895651338947fa8d4b1c200206ece192258406  sing-box-1.14.11-android-arm64.tar.gz
ab58bbc2946eca4568e846bb1d03d0198c3d895970c8a8f9ef33e46ccbac4720  sing-box-1.14.11-android-arm.tar.gz
7b19a2b181be2aca66cb909ec45516b61f7057b08554487fab1d0328a0fd56da  sing-box-1.14.11-android-amd64.tar.gz
8c96f1e85d85bea3768b5ece8b1fc999c00d22f14283fc11ae950601eeb4f1b0  sing-box-1.14.11-android-386.tar.gz
```

Bundled binaries (extracted unmodified from the tarballs above):

```
960cd51101f59ebce8e6007a28b64a34ab1ab414a6c863b72e5b96b3b34701d6  arm64-v8a/libsingbox.so
700f107db13f33d0d1f48a38fe0fb9420d74747af04f849857a70fb6125156c0  armeabi-v7a/libsingbox.so
c135b97e52777769438479c99b9b315dec8baf56b29f7d3aec70d1ba5fcf8ea7  x86_64/libsingbox.so
b14b26784181e6c27cf2b1a0314934f7ccdf9010b8e5eb23745678b3d681dec7  x86/libsingbox.so
```

## ZXing core 3.5.3 (QR decoding)

Apache License 2.0. `app/libs/zxing-core.jar` is the unmodified
official Maven Central artifact `com.google.zxing:core:3.5.3`,
SHA-1 `ca1349214a356cd7958651b2d5a0e1f3811a9c4b` (as published by
Maven Central, verified before use), SHA-256
`8d8064c1636fdaef7189dd9055c7d59950a8940a12f2293956446ec3c109fd82`.
Used only to decode QR codes in the built-in scanner.
