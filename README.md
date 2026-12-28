# IcyNG

<p align="center"><img src="docs/assets/icon.png" width="120" alt="IcyNG icon"></p>

**English** · [فارسی](#فارسی)

IcyNG is an original, open-source Android VPN client with a PattNG/PattN
feature scope and its own blue-and-black identity: config list grouped
by subscription, one-tap connect, live stats, Persian-first RTL with
full English LTR. Original code and icons; nothing copied from PattNG.

No configuration or subscription is embedded in the app: you import
your own configs/subscriptions at runtime, and they never leave your
device except to connect to the servers you chose.

## Features

- Protocols: VMess, VLESS, Shadowsocks, SOCKS, HTTP, Trojan,
  WireGuard, Hysteria2, MASQUE (Xray core); TUIC, AnyTLS, NaiveProxy,
  ShadowTLS (sing-box core, as in PattN); Aether profiles with
  Psiphon inside/outside/only
- Add via QR, clipboard, local file, policy group, proxy chain, or
  field-by-field manual editor; Aether editor with all fields
- Config list grouped by subscription/Default with counter, type,
  address and real-delay ping; search, sort, test all, cleanup
- Subscriptions: update/test/sort, quota, expiry, support link,
  announce display
- Routing: custom rules, Iran bypass, block ads, IPv6, per-app
  proxy, single DNS (plain/DoH/TCP), fragment, MTU, proxy-only,
  LAN allow, block QUIC, kill switch
- Encrypted backup/restore; geo data update with SHA-256 verify and
  rollback; live log with explicit error stage
- Exit IP/country shown only as reported by the check service;
  MASQUE/WARP anycast exit country is never promised
- Simple update check in About (opens the release page in the
  browser; the app never installs APKs itself)
- Widget, QS tile and notification with connect/disconnect/restart
- Persian (RTL) + English (LTR); light/dark/system appearance
- Feature scope: see [FEATURE-MATRIX.md](FEATURE-MATRIX.md) — only
  PattNG/PattN features; everything else was deleted, not hidden

## Install (APK)

Download the arm64-v8a APK (most modern 64-bit phones) or the
universal APK from the [Releases](../../releases) page and open it on
your phone. Minimum Android 7.0 (API 24). Then import your own
subscription/config inside the app.

## Build from source

The source package root is `source/`; run every build command from
inside that directory (the folder containing `fetch-cores.sh`,
`build-manual.sh` and `app/`).

Requirements: JDK 17, Android SDK (platform 36, build-tools 36).

```bash
# 1) Fetch the cores + ZXing (pinned, SHA-256 verified):
bash fetch-cores.sh
#    - ZXing core 3.5.3 -> app/libs/zxing-core.jar
#    (see CREDITS.md / NOTICES.md for versions + SHA-256):
#    - patterniha AndroidLibXrayLite v26.12.27 -> app/libs/libv2ray.aar
#    - CluvexStudio Aether v2.5.0 Android tarball -> extract per-ABI
#      libaether.so / libpsiphon.so into
#      app/src/main/jniLibs/<abi>/ (no x86 build exists upstream)
#    - SagerNet sing-box v1.14.11 official Android tarballs -> per-ABI
#      libsingbox.so into app/src/main/jniLibs/<abi>/
# 2) Build with Gradle (normal path):
./gradlew assembleRelease
```

`build-manual.sh` is an offline fallback that builds with SDK
build-tools directly; it expects your own signing keystore outside
the repo (see `.gitignore` — never commit a keystore).

Tests (synthetic configs only): `tests/run-tests.sh`

## License & credits

IcyNG's own code is licensed under the **GNU GPL-3.0** — see
[LICENSE](LICENSE). Third-party cores/libraries keep their own
licenses and are credited in [CREDITS.md](CREDITS.md),
[NOTICES.md](NOTICES.md) and [NOTICE](NOTICE).

---

## فارسی

IcyNG یک کلاینت VPN اندرویدی اوپن‌سورس با دامنه قابلیت‌های
PattNG/PattN و هویت اختصاصی آبی و مشکی است: لیست کانفیگ گروه‌بندی‌شده
بر اساس اشتراک، اتصال با یک ضربه، آمار زنده، فارسی راست‌به‌چپ و
انگلیسی چپ‌به‌راست. کد و آیکن‌ها اصیل‌اند و از PattNG کپی نشده‌اند.

هیچ کانفیگ یا اشتراکی داخل برنامه نیست؛ کانفیگ و اشتراک خودتان را
داخل برنامه وارد می‌کنید.

### قابلیت‌ها

- پروتکل‌ها: VMess، ‏VLESS، ‏Shadowsocks، ‏SOCKS، ‏HTTP، ‏Trojan،
  ‏WireGuard، ‏Hysteria2، ‏MASQUE (هسته Xray)؛ ‏TUIC، ‏AnyTLS،
  ‏NaiveProxy، ‏ShadowTLS (هسته sing-box، مثل PattN)؛ پروفایل‌های
  Aether با Psiphon داخل/بیرون/فقط
- افزودن با QR، کلیپ‌بورد، فایل محلی، گروه سیاست، زنجیره پروکسی یا
  ویرایشگر دستی فیلدبه‌فیلد؛ ویرایشگر Aether با همه فیلدها
- لیست کانفیگ گروه‌بندی‌شده اشتراک/پیش‌فرض با شمارنده، نوع، آدرس و
  پینگ واقعی؛ جستجو، مرتب‌سازی، تست همه، پاک‌سازی
- اشتراک‌ها: به‌روزرسانی/تست/مرتب‌سازی، سهمیه، انقضا، لینک
  پشتیبانی و نمایش اعلان
- مسیریابی: قوانین سفارشی، دورزدن ایران، مسدودکردن تبلیغات،
  ‏IPv6، پروکسی هر برنامه، DNS تکی (plain/DoH/TCP)، ‏fragment،
  ‏MTU، فقط پروکسی، اجازه LAN، مسدودکردن QUIC، کلید قطع اضطراری
- پشتیبان/بازیابی رمزگذاری‌شده؛ به‌روزرسانی داده geo با بررسی
  SHA-256 و بازگشت؛ گزارش زنده با مرحله دقیق خطا
- IP/کشور خروجی فقط همان‌طور که سرویس بررسی گزارش می‌دهد؛ کشور
  خروجی MASQUE/WARP ‏(anycast) هرگز تضمین نمی‌شود
- بررسی ساده به‌روزرسانی در «درباره» (صفحه انتشار در مرورگر باز
  می‌شود؛ برنامه خودش APK نصب نمی‌کند)
- ویجت، کاشی تنظیمات سریع و نوتیفیکیشن با اتصال/قطع/ری‌استارت
- فارسی و انگلیسی کامل؛ ظاهر روشن/تیره/سیستم

### نصب

از صفحه [Releases](../../releases) فایل arm64-v8a (بیشتر گوشی‌های
۶۴بیتی) یا یونیورسال را دانلود و روی گوشی باز کنید. حداقل اندروید ۷.

### لایسنس و تشکر

کد خود IcyNG تحت **GPL-3.0** منتشر می‌شود ([LICENSE](LICENSE)).
هسته‌ها و کتابخانه‌های دیگران لایسنس خودشان را دارند و در
[CREDITS.md](CREDITS.md) و [NOTICES.md](NOTICES.md) نام برده شده‌اند.
