# vc33000 — apply of vc32900 defect solutions (source only)

Basis: vc32900 source (SHA-256
6d453ad56ec41d954f91764fca4e76023f9e00753157fd6358822fe136af2ad5).
Internal versionCode 33000. No public version and no APK in this
chunk (Ali cancelled APK build until further instruction).

Applied in one piece: th final patch + Hysteria v1 engine delta,
own-share P1/integration fixes, ag fz cores final2 (gateway unix
closure), Ali android package apply, ali pc QA solutions patch,
th lyrebird gate + version/PT delta, PattNG-defects items
(http-subscription consent, Cloudflare DNS/ping defaults,
connInfoUrl empty by default, CI action SHA pins, extractNativeLibs
reason documented).

Decisions applied: minSdk 29 stays (README corrected);
QUERY_ALL_PACKAGES stays; real system update notification
(one per new tag, tap opens the official release page, stale
cleared, banner fallback without POST_NOTIFICATIONS).

Native: libhysteria1/libpsiphon/liblyrebird/libicybindshim pins +
SHA256SUMS in tree; .so binaries travel in the pinned
fetch/changed-files artifact, not in the text source patch.
Lyrebird version discrepancy (0.10.2 claim vs official
lyrebird-0.8.1) is documented in fetch-cores.sh and
tools/build-lyrebird.sh, fail-closed, not silently picked.
PT temporary loopback listener remains documented; closing it
needs a PT binary with unix/auth support.

Five removals stay removed; ten additions stay; encrypted-only
backup; only https://github.com/IcyClient/IcyNG.
