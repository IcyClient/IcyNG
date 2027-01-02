# Core / reference update check — 2026-12-31 (vc31900 unified tree; checked on vc31800)

> vc32700 note: this is the historical vc31900/vc31800 check.
> The sing-box row below no longer describes the tree: sing-box
> (and TUIC/Naive/AnyTLS/ShadowTLS) was removed completely in
> vc32700, so there is no sing-box pin to update. The 16KB gap
> is now libpsiphon only: previously bad=4 across
> libpsiphon+libsingbox on arm64-v8a/x86_64, so expected bad=2
> from the same pinned libpsiphon — derived, not re-measured in
> the source-only vc32700 chunk, and not claimed fixed. Current
> pins: AndroidLibXrayLite v26.12.30, Aether v2.5.0 (with
> libpsiphon inside), ZXing 3.6.0, hev-socks5-tunnel 2.21.0,
> Tor 0.4.9.18 (tor-android 0.4.9.18.1), lyrebird 0.10.2
> (self-built). Toolchain: AGP 9.5.3 / Gradle 9.9.4 /
> Kotlin 2.5.0, compileSdk 37.1 / targetSdk 37 / minSdk 29.
> See
> docs/CHUNK-VC32700-REMOVALS.md.

Checked against upstream releases on 2026-12-31. No separate tree;
applicable results only are recorded here, pins stay fail-closed in
fetch-cores.sh / NOTICES.md with SHA-256 verification.

Superseded by the vc32100 core-update review
(ICYNG-CORE-UPDATE-REVIEW-VC32100-2026-12-31.md): patterniha
AndroidLibXrayLite v26.12.30 (libv2ray.aar 0fe8b144) was adopted
in vc32200; ZXing core 3.6.0 exists upstream but is not adopted
here (evidence choice still open), so the 3.5.3 pin stays. The
table below is the historical vc31900/vc31800 check; its
"already current" rows for those two items no longer apply.

| Core / reference | Pinned in tree | Upstream latest found | Applied? |
|---|---|---|---|
| AndroidLibXrayLite (patterniha, Xray-core) | v26.12.27, libv2ray.aar b3de4fd0 | no newer patterniha release found; 2dust upstream is a different line (no dialMode/Decoy222/MASQUE fork features) | No — already current for the fork line; switching lines would drop fork features |
| Aether (CluvexStudio) | v2.5.0, commit 88393a60, arm64 24e5ada7 | v2.5.0 is the latest official CluvexStudio release; "2.5.4" seen only as patterniha-fork pin in third-party clients, no official release | No — official pin kept; fork binary not adopted (hashes/licence/phone proof) |
| sing-box (SagerNet) | v1.14.12 official android binaries, hashes in NOTICES.md | v1.14.12 (2026-12-28) latest stable; v1.15.0-beta.7 is pre-release | No — already latest stable; beta not adopted. 16KB bad=4 (libsingbox/libpsiphon prebuilt alignment) NOT fixed by this version; needs upstream relink -Wl,-z,max-page-size=16384 |
| Psiphon tunnel core | bundled unmodified inside Aether v2.5.0 tarball as libpsiphon.so | upstream library v2.0.44 (2026-11-26) exists | No — Psiphon behaviour untouched by rule; swapping the bundled binary breaks the Aether tarball pin/hashes and needs official-lane rebuild + real-phone exit-country proof. Candidate for a future core bump, not a blocker |
| ZXing core | 3.5.3 Maven, 8d8064c1 | 3.5.3 current | No — already current |
| hev-socks5-tunnel | 2.21.0 pinned AAR bundled vc32800 (Hev TUN, default off) | 2.21.0 | No — pinned official release, SHA-256 verified in fetch-cores.sh |
| PattNG / PattN (reference) | behaviour/structure reference only, no code/data/keys copied | — | Scan/settings parity already reconciled in tree; nothing copied |
| Kotlin / Gradle / AGP | Kotlin 2.0.21, Gradle 8.11.1 | newer exist | No — toolchain bump is not a core update; would need full Android build + phone proof, deferred to official lane |

Conclusion: no applicable core update to apply in vc31900; every pin
is at its latest official stable for its line except Psiphon
(bundled-by-Aether, see above) and the 16KB alignment of the
prebuilt libpsiphon/libsingbox (bad=4, upstream relink required,
not claimed fixed). Phone proof still 0/870; not release-ready.
