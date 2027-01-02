# ag fz remaining hunks — vc31700

Tree: merge-vc31700 (copy of vc31600 merged tree). Static edits only; no build/test/phone test. Ledger remains 0/870, nothing closed.

Identification: hunks in /tmp/agfz-rejs/**/*.rej (excluding strings.xml, MANIFEST, build.gradle) whose added lines are not all present in target. That yields 50 hunks across 20 files, not 57 — discrepancy with vc31600 note recorded; no further unapplied hunks found by this criterion (also at length thresholds 0/10/20/25).

Counts: applied 36, duplicate-equivalent 14, still-unapplied 0.
Psiphon/Serverless engines untouched; no-plaintext/stricter behavior preserved.

| # | File | Hunk | Status | Evidence |
|---|---|---|---|---|
| 0 | app/src/main/AndroidManifest.xml | @@ -44,20 +50,30 @@ | applied | Manifest forceDark/localeConfig/taskAffinity/adjustResize/shortcuts/ACTION_SEND, QrScan configChanges, widget permission; resources exist |
| 1 | app/src/main/java/com/ali/icyng/AetherEngine.kt | @@ -1430,7 +1455,7 @@ | duplicate | AetherEngine writeBytes already; no Files.write |
| 2 | app/src/main/java/com/ali/icyng/AetherEngine.kt | @@ -1766,12 +1796,17 @@ | applied | ENDPOINT_PATTERN + validEndpointHost rejects % zone and private IPv4/IPv6 (stricter) |
| 3 | app/src/main/java/com/ali/icyng/AetherEngine.kt | @@ -1793,7 +1828,7 @@ | applied | parseEndpointLog uses ENDPOINT_PATTERN |
| 4 | app/src/main/java/com/ali/icyng/AetherEngine.kt | @@ -1812,7 +1847,7 @@ | applied | gool remembers uses ENDPOINT_PATTERN |
| 5 | app/src/main/java/com/ali/icyng/AetherEngine.kt | @@ -1832,7 +1867,7 @@ | applied | inner/outer uses ENDPOINT_PATTERN |
| 6 | app/src/main/java/com/ali/icyng/AetherEngine.kt | @@ -1858,7 +1893,7 @@ | applied | parseHopEndpointLog marks uses ENDPOINT_PATTERN |
| 7 | app/src/main/java/com/ali/icyng/CertGen.kt | @@ -243,7 +249,14 @@ | duplicate | CertGen validityTime Generalized/UTCTime equivalent |
| 8 | app/src/main/java/com/ali/icyng/ExitInfo.kt | @@ -84,9 +84,9 @@ | duplicate | ExitInfo regex superset incl comma |
| 9 | app/src/main/java/com/ali/icyng/FreeConfigFetcher.kt | @@ -151,10 +156,15 @@ | applied | FreeConfigFetcher degraded no error-save + Health.redact |
| 10 | app/src/main/java/com/ali/icyng/GeoUpdate.kt | @@ -133,21 +133,25 @@ | applied | GeoUpdate streaming category parse, corrupt->null, bounded |
| 11 | app/src/main/java/com/ali/icyng/Health.kt | @@ -744,14 +752,24 @@ | applied | Health realDelayUrl private/loopback reject, query/fragment strip both branches |
| 12 | app/src/main/java/com/ali/icyng/Health.kt | @@ -1064,9 +1082,14 @@ | applied | Health httpsGetViaSocks userinfo/control reject, connect budget cap |
| 13 | app/src/main/java/com/ali/icyng/IcyTileService.kt | @@ -48,28 +55,36 @@ | applied | Tile unlockAndRun API26 guard, startSvc recursion bug fixed, requestCode 71 |
| 14 | app/src/main/java/com/ali/icyng/IcyVpnService.kt | @@ -59,10 +59,10 @@ | applied | IcyVpnService stats/health threads @Volatile |
| 15 | app/src/main/java/com/ali/icyng/IcyVpnService.kt | @@ -2791,15 +3025,18 @@ | applied | Notification FOREGROUND_SERVICE_IMMEDIATE + VISIBILITY_PRIVATE; bidi part duplicate via sanitizeNotificationName |
| 16 | app/src/main/java/com/ali/icyng/IcyWidgetProvider.kt | @@ -92,16 +109,18 @@ | applied | Widget minTierHeightDp wired, Large/XLarge overrides |
| 17 | app/src/main/java/com/ali/icyng/L10n.kt | @@ -210,9 +220,11 @@ | duplicate | L10n duration negative clamp present |
| 18 | app/src/main/java/com/ali/icyng/MainActivity.kt | @@ -413,7 +452,7 @@ | applied | MainActivity dynamicColor default false init+toggle |
| 19 | app/src/main/java/com/ali/icyng/MainActivity.kt | @@ -641,8 +715,11 @@ | applied | onDestroy cancel requires !changingConfigurations && sheetStack empty |
| 20 | app/src/main/java/com/ali/icyng/MainActivity.kt | @@ -3251,8 +3587,7 @@ | duplicate | No Files.readAllBytes in MainActivity |
| 21 | app/src/main/java/com/ali/icyng/MainActivity.kt | @@ -4196,10 +4573,14 @@ | applied | doDeleteProfile clearAllowInsecureConsent only if deleted |
| 22 | app/src/main/java/com/ali/icyng/MainActivity.kt | @@ -5036,13 +5484,24 @@ | applied | Scan IP-family widen on mismatch, persistent result, no endpoint in toast |
| 23 | app/src/main/java/com/ali/icyng/MainActivity.kt | @@ -5474,49 +5941,147 @@ | applied | Preview-first import, lone subscription host-only preview, selection not moved on import |
| 24 | app/src/main/java/com/ali/icyng/MainActivity.kt | @@ -6985,15 +7739,44 @@ | applied | Healthy APK not re-downloaded, SHA256SUMS fallback on digest verify fail |
| 25 | app/src/main/java/com/ali/icyng/MainActivity.kt | @@ -7330,7 +8119,7 @@ | duplicate | readFileText readBytes present |
| 26 | app/src/main/java/com/ali/icyng/MainActivity.kt | @@ -8426,7 +9337,7 @@ | applied | Backup paste prompt masked |
| 27 | app/src/main/java/com/ali/icyng/MainActivity.kt | @@ -9097,22 +10083,13 @@ | applied | fmtBytes/fmtDur delegate L10n, startupRan9 volatile |
| 28 | app/src/main/java/com/ali/icyng/Profile.kt | @@ -3401,14 +3545,14 @@ | duplicate | Profile Clash tls/scv truthy superset |
| 29 | app/src/main/java/com/ali/icyng/Profile.kt | @@ -3461,12 +3610,33 @@ | applied | Clash plugin headers, udp-over-tcp, WG ipv6; reserved/keepalive already present |
| 30 | app/src/main/java/com/ali/icyng/QrScanActivity.kt | @@ -393,25 +536,52 @@ | applied | Qr gallery dims cap + coarse-to-fine retry; EXIF stronger already |
| 31 | app/src/main/java/com/ali/icyng/QrScanActivity.kt | @@ -472,8 +644,7 @@ | duplicate | Qr exactly-once claim present |
| 32 | app/src/main/java/com/ali/icyng/SingBoxEngine.kt | @@ -593,8 +610,15 @@ | applied | SingBox utls versioned fingerprint normalized, allowlist after |
| 33 | app/src/main/java/com/ali/icyng/Store.kt | @@ -97,7 +151,7 @@ | duplicate | Store snapshotShouldReplace map form present |
| 34 | app/src/main/java/com/ali/icyng/Store.kt | @@ -361,18 +500,12 @@ | duplicate | Store recovery encrypt-fail encrypted-only, no dataPlain write |
| 35 | app/src/main/java/com/ali/icyng/Store.kt | @@ -881,30 +1019,12 @@ | duplicate | Store save encrypt-fail writes nothing readable |
| 36 | app/src/main/java/com/ali/icyng/Store.kt | @@ -1302,16 +1422,14 @@ | duplicate | Store restore encrypt-fail encrypted-only; empty if no-op not ported |
| 37 | app/src/main/java/com/ali/icyng/StoreData.kt | @@ -134,10 +134,24 @@ | applied | StoreData snapshotChecksum + key exclusion; Store snapshot checksum block un-mangled into same commit |
| 38 | app/src/main/java/com/ali/icyng/StoreData.kt | @@ -299,10 +319,39 @@ | applied | snapshotMainAuthoritative gate, stricter eligible floor kept |
| 39 | app/src/main/java/com/ali/icyng/StoreData.kt | @@ -1185,7 +1257,7 @@ | applied | userAgent cap 1024, clearIfOver kept |
| 40 | app/src/main/java/com/ali/icyng/StoreData.kt | @@ -1218,8 +1290,8 @@ | applied | filter caps 4096, clearIfOver kept |
| 41 | app/src/main/java/com/ali/icyng/Subscription.kt | @@ -667,13 +703,32 @@ | applied | Subscription unique ownedIds shrink denominator |
| 42 | app/src/main/java/com/ali/icyng/Updater.kt | @@ -240,10 +275,17 @@ | applied | Updater parseVersion LongArray saturating, stricter parsing kept |
| 43 | app/src/main/java/com/ali/icyng/Updater.kt | @@ -424,10 +511,16 @@ | applied | Updater pendingExpiry adapted, stricter delete kept |
| 44 | app/src/main/java/com/ali/icyng/XrayConfig.kt | @@ -2259,7 +2273,8 @@ | duplicate | Xray custom rules scoped to present inbounds, marker comment added |
| 45 | app/src/main/java/com/ali/icyng/XrayConfig.kt | @@ -3069,13 +3102,16 @@ | duplicate | Xray preset Iran/LAN tun/proxy scoping present, marker added |
| 46 | app/src/main/java/com/ali/icyng/XrayConfig.kt | @@ -3549,13 +3596,34 @@ | applied | WS maxEarlyData/earlyDataHeaderName clamped/validated; Host dedup already |
| 47 | app/src/main/java/com/ali/icyng/XrayConfig.kt | @@ -3693,7 +3766,8 @@ | applied | Happy Eyeballs prioritizeIPv6 from preferIpv6 |
| 48 | app/src/main/java/com/ali/icyng/XrayConfig.kt | @@ -4002,15 +4081,18 @@ | applied | SS udpOverTcpVersion clamp + fragment gate; fm/mux already |
| 49 | app/src/main/java/com/ali/icyng/XrayConfig.kt | @@ -4028,9 +4110,12 @@ | applied | SOCKS/HTTP fragment gate + muxJson; fm already |

Caveat: compile/runtime unverified; same-build real-phone test required before any closure.
