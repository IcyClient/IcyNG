# IcyNG v3.04 / vc32700 — removals (source-only, no APK)

Basis: vc32600. versionName stays 3.04; versionCode 32600 ->
32700 (`app/build.gradle` and the current-state docs). This
chunk is source-only: no APK was built here, nothing here is
phone evidence, and the build is not stable/final/release-ready.
Repository: https://github.com/IcyClient/IcyNG

## Removed completely

- **sing-box engine/library**: `libsingbox.so` is no longer
  fetched, packaged, required or credited. The download block
  and its pinned hashes are gone from `fetch-cores.sh`, the
  credits/hashes are gone from CREDITS.md / NOTICE.md /
  NOTICES.md, and the SBOM no longer lists it. A stale
  `libsingbox.so` left in `app/src/main/jniLibs/<abi>/` is an
  unexpected native library and aborts `fetch-cores.sh`,
  `build-manual.sh` and `tools/check-native.py`; delete it.
  `tools/check-apk.py` fails any APK that still contains it
  (exact native-set check).
- **TUIC, NaiveProxy, AnyTLS, ShadowTLS**: removed with the
  sing-box engine. Their share links (`tuic://`, `naive://`,
  `naive+https://`, `anytls://`, `shadowtls://`) are no longer
  imported.
- **Standalone Psiphon**: standalone Psiphon profiles and
  `psiphon://` links are removed. **Psiphon inside Aether
  stays** (`libpsiphon.so` still ships inside the Aether
  tarball, Psiphon inside/chain/reverse/only within an Aether
  profile).
- **Clash YAML import**: YAML proxy lists are no longer
  imported. **Typed-outbound JSON import is removed too**:
  every outbound carrying a `type` key is rejected unsupported.
  Xray JSON (`protocol` key) for kept protocols and Serverless/
  MITM full Xray custom configs still import; SIP008
  Shadowsocks lists still import directly.
- **`FLAG_SECURE`**: screenshot/recents blocking is removed;
  the window no longer sets the secure flag.

## Kept

Serverless and MITM-DomainFronting custom configs, free
configs, speed test, 8 themes, 4 widgets, bundled Vazirmatn
font, in-app help, in-app verified update, and encrypted
storage + encrypted backup. **Hysteria2 is kept via Xray**
(it never needed the sing-box engine in this tree's kept
path). Aether profiles, WireGuard, MASQUE and the other Xray
protocols are unchanged in scope.

## Migration / drop behaviour for existing data

- Stored profiles whose protocol was removed (TUIC / Naive /
  AnyTLS / ShadowTLS, by stored protocol field or by removed
  share-link scheme) are **retained fail-closed**: they stay
  visible as unsupported, are never auto-deleted, never pinged
  or auto-delete candidates, and are counted separately as
  removed profiles (not corrupt records), so saving the rest
  of the user data is never blocked. The user can delete them
  manually. Everything else (kept profiles, subscriptions,
  settings, encrypted backup generations) is preserved.
- Stored **standalone Psiphon profiles migrate to an Aether
  Psiphon-only profile** instead of being dropped, and
  references to them (selected profile, favorites, chain /
  exit-proxy / was-connected references) are remapped to the
  migrated profile id.
- Subscriptions that still serve removed-protocol links simply
  yield fewer profiles on the next update: those entries are
  skipped, kept entries import as before. Clash YAML
  subscription bodies are no longer parsed as proxy lists.
- Encrypted backups made before vc32700 restore through the
  same decode path, so the same retained-fail-closed /
  Psiphon migration applies to restored data. No plaintext backup is
  written; only the encrypted generations remain.

## Native libraries and 16KB alignment (honest)

Required native set per ABI:

| ABI | jniLibs | From `libv2ray.aar` |
|---|---|---|
| arm64-v8a | libaether.so, libpsiphon.so | libgojni.so |
| armeabi-v7a | libaether.so, libpsiphon.so | libgojni.so |
| x86_64 | libaether.so, libpsiphon.so | libgojni.so |
| x86 | — (none) | libgojni.so only |

x86 has no Aether/Psiphon build upstream (documented
exception; those engines report unavailable on x86, Xray
still works). Enforced fail-closed in `fetch-cores.sh`,
`build-manual.sh`, `tools/check-native.py`,
`tools/check-apk.py`, `tools/generate-sbom.py` and the Gradle
`verifyNativeLibs` gate.

16KB page alignment is **still open and not claimed fixed**.
The previously measured state was bad=4: `libpsiphon.so` and
`libsingbox.so` both at p_align=0x1000 on the two 64-bit ABIs
(arm64-v8a, x86_64). With sing-box removed and the same pinned
Aether v2.5.0 tarball (hence the same `libpsiphon.so`), the
expected remaining count is **bad=2, libpsiphon only**. That
number is derived from the earlier evidence in this tree, not
re-measured in this source-only chunk (no native binaries or
APK were produced here); the next build chunk must re-run
`tools/check-native.py` on the fetched cores and record the
raw result. Release builds stay blocked by the gate until an
upstream 16KB-aligned libpsiphon exists.

## Tools

- `tools/proto12.py` is **deleted**: it was a local traffic
  harness that drove a bundled sing-box binary as both server
  and client for 12 protocols, four of which no longer exist
  in the app. Keeping it would have kept a sing-box dependency
  and stale protocol claims alive; kept-protocol traffic proof
  belongs to the build/phone evidence of the next chunk, not
  to a removed engine. Its past results in older evidence
  packages are historical and do not describe vc32700.
- `sbom.json` was updated by removing the four sing-box
  components (16 -> 12 components); every other component,
  hash and size is unchanged. `tools/generate-sbom.py` now
  expects the vc32700 set above and still fails closed on a
  missing component, so the next build chunk regenerates
  `sbom.json` from the actual fetched binaries.

## Docs

Current-state docs were updated to vc32700 (README,
FEATURE-MATRIX, CREDITS, NOTICE, NOTICES, docs/ENGINES,
docs/DEPENDENCIES, docs/CORE-UPDATE-CHECK-2026-12-31,
docs/UPDATE-SPEC, docs/PLAY-RELEASE, docs/QA306-STATUS,
docs/QA306-TRACE, docs/INSTALL-CHECK, docs/RELEASE-SIGNING,
CONTRIBUTING). Historical CHUNK/MERGE/LEDGER/QA-REPORT/design
documents were not rewritten; where their header claimed a
current state, a superseded note was added instead. Remaining
mentions of the removed items in current-state docs are
removal/migration statements like this file, not feature
claims.

## Still open

Everything that was open stays open: QA306 179 open / 77
partial / 50 needing a phone / 0 passed (286 + 50 = 336,
8 P1), phone proof 0/870, data-preservation and multi-cycle
upgrade retest on a real phone (including the vc32700
retained-fail-closed and Psiphon migration above), Serverless/MITM with
real traffic, Psiphon exit in the user-selected country,
libpsiphon 16KB alignment, Hev TUN absent, AAB not built.
Nothing in this chunk closes any of those.
