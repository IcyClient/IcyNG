# IcyNG release staging (no F-Droid)

Built on the Android side (this folder): signed+unsigned APKs
for every ABI plus universal (internal line, same certificate
on all signed files). Publication signing remains a separate
release step; nothing here is published.

- `IcyNG-v<version>-arm64-v8a.apk`
- `IcyNG-v<version>-armeabi-v7a.apk`
- `IcyNG-v<version>-x86_64.apk`
- `IcyNG-v<version>-x86.apk`
- `IcyNG-v<version>.apk` (universal)
- `SHA256SUMS-unsigned.txt` (hashes of the unsigned inputs)

Main account only (private keys never leave it; no fake .sig
was made here):

1. Sign each APK with Ali's Android key (apksigner, v2/v3),
   keeping the file names above.
2. Detached-sign each FINAL signed APK with the release GPG
   key: `gpg --detach-sign --armor -o <name>.apk.sig <name>.apk`
   (the .sig must cover the final signed bytes, so it comes
   after APK signing, never before).
3. Export the matching public key as `public-key.asc`:
   `gpg --armor --export <key-id> > public-key.asc`
4. Write `SHA256SUMS.txt` over the FINAL signed APKs (the
   users verify the downloaded APK against it manually
   (update is notify-only, no in-app install);
   `SHA256SUMS-unsigned.txt` is staging-only and must not be
   uploaded as the signed sums).
5. Upload to the GitHub Release: every APK, every `.apk.sig`,
   `SHA256SUMS.txt`, and `public-key.asc`. No F-Droid.
6. Small updates go out as GitHub pre-releases, big updates as
   full releases; the app supports both (Check pre-release
   toggle in the Update tab, fixed repo https://github.com/IcyClient/IcyNG).

Not final / not phone-proven until real-device tests pass;
publishing waits for Ali's confirmation.
