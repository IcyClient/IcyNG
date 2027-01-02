# IcyNG

<p align="center"><img src="docs/assets/icon.png" width="120" alt="IcyNG icon"></p>

**English** · [فارسی](#فارسی)

IcyNG is an original, open-source Android VPN client with a focused
feature scope and its own blue-and-black identity: config list grouped
by subscription, one-tap connect, live stats, 5 languages, phone-default
language, RTL for fa/ar/ur, English digits. Original code and icons; nothing copied from other clients.

No configuration or subscription is embedded in the app: you import
your own configs/subscriptions at runtime, and they never leave your
device except to connect to the servers you chose.

## Features

- Protocols: VMess, VLESS, Shadowsocks, SOCKS, HTTP, Trojan,
  WireGuard, Hysteria2, MASQUE (Xray core); Aether profiles
  with Psiphon inside Aether
  (no standalone Psiphon profile)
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
- Update tab: check for a newer release (stable/pre-release
  channel, installed-ABI asset and its SHA-256 digest shown when
  published); tapping opens the official release page in the
  browser. The app never downloads or installs an APK itself
  (notify-only, no REQUEST_INSTALL_PACKAGES)
- Serverless / MITM-DomainFronting custom configs, free configs,
  speed test, in-app help
- 1 resizable widget, QS tile and notification with connect/disconnect/restart
- 5 languages (fa/en/ar/tr/ru), phone-default, manual choice
  kept; 5 themes + light/dark/system appearance, bundled
  Vazirmatn font
- Feature scope: see [FEATURE-MATRIX.md](FEATURE-MATRIX.md) — only the
  in-scope features; everything else was deleted, not hidden

## Install (APK)

When a release is published, download the arm64-v8a APK or the
universal APK from the Releases page of
https://github.com/IcyClient/IcyNG . Internal candidates such as
vc32900 (v3.04) are unpublished and are not on Releases. Open it on
your phone. Minimum Android 10 (API 29); Android 7-9 are not
supported. Then import your own
subscription/config inside the app.

## Build from source

Run every build command from the repository root (the folder
inside that directory (the folder containing `fetch-cores.sh`,
`build-manual.sh` and `app/`).

Requirements: JDK 17, Android SDK (platform 37.1, build-tools
37.0.0), Go 1.26 + git, and Android NDK r26d with
ANDROID_NDK_HOME pointing at it (the 16KB-aligned
libpsiphon is built from pinned official source with the NDK
clang). The
build scripts refuse to run without ANDROID_NDK_HOME and a
verified NDK revision pin.

```bash
# 1) Build the pinned native engines:
bash tools/build-hysteria1.sh  # hysteria v1.3.5 -> libhysteria1.so (no official Android v1 binary)
bash tools/build-psiphon-16kb.sh  # aligned libpsiphon.so (16KB)
# 2) Fetch the cores + ZXing (pinned, SHA-256 verified):
bash fetch-cores.sh
#    - heiher hev-socks5-tunnel 2.21.0 AAR (all ABIs)
#    - ZXing core 3.6.0 -> app/libs/zxing-core.jar
#    (see CREDITS.md / NOTICES.md for versions + SHA-256):
#    - patterniha AndroidLibXrayLite v26.12.30 -> app/libs/libv2ray.aar
#    - CluvexStudio Aether v2.5.0 Android tarball -> extract per-ABI
#      libaether.so / libpsiphon.so into
#      app/src/main/jniLibs/<abi>/ (no x86 build exists upstream)
# 3) Build with Gradle (normal path):
./gradlew assembleRelease
```

`build-manual.sh` is an offline fallback that builds with SDK
build-tools directly; it expects your own signing keystore outside
the repo (see `.gitignore` — never commit a keystore).

Tests (synthetic configs only): `tests/run-tests.sh`.
kotlinc needs a large heap for this tree: run with
`JAVA_OPTS=-Xmx3g tests/run-tests.sh` (default heap OOMs in IR
lowering on Profile.kt; -Xmx2g compiled on Ali android's machine
but -Xmx3g is the verified setting here).

## License & credits

IcyNG's own code is licensed under the **GNU GPL-3.0** — see
[LICENSE.md](LICENSE.md). Third-party cores/libraries keep their own
licenses and are credited in [CREDITS.md](CREDITS.md),
[NOTICES.md](NOTICES.md) and [NOTICE.md](NOTICE.md).

---

## فارسی

IcyNG یک کلاینت VPN اندرویدی اوپن‌سورس با دامنه قابلیت‌های
هویت اختصاصی آبی و مشکی است: لیست کانفیگ گروه‌بندی‌شده
بر اساس اشتراک، اتصال با یک ضربه، آمار زنده، فارسی راست‌به‌چپ و
انگلیسی چپ‌به‌راست. کد و آیکن‌ها اصیل‌اند و از کلاینت‌های دیگر کپی نشده‌اند.

هیچ کانفیگ یا اشتراکی داخل برنامه نیست؛ کانفیگ و اشتراک خودتان را
داخل برنامه وارد می‌کنید.

### قابلیت‌ها

- پروتکل‌ها: VMess، ‏VLESS، ‏Shadowsocks، ‏SOCKS، ‏HTTP، ‏Trojan،
  ‏WireGuard، ‏Hysteria2، ‏MASQUE (هسته Xray)؛ پروفایل Tor
  Aether با Psiphon داخل Aether (بدون پروفایل مستقل Psiphon)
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
- تب به‌روزرسانی: بررسی نسخه جدید (کانال پایدار/پیش‌انتشار، فایل
  متناسب با ABI نصب‌شده و هش SHA-256 آن هرگاه منتشر شده باشد)؛ با
  لمس، صفحه رسمی انتشار در مرورگر باز می‌شود. برنامه خودش هرگز APK
  دانلود یا نصب نمی‌کند (فقط اعلان، بدون REQUEST_INSTALL_PACKAGES)
- Serverless / MITM، کانفیگ رایگان، تست سرعت و راهنمای داخل برنامه
- ۴ ویجت، کاشی تنظیمات سریع و نوتیفیکیشن با اتصال/قطع/ری‌استارت
- ۵ زبان، زبان پیش‌فرض گوشی؛ ۵ تم + ظاهر روشن/تیره/سیستم، فونت وزیرمتن

### نصب

از صفحه Releases در https://github.com/IcyClient/IcyNG فایل arm64-v8a (بیشتر گوشی‌های
۶۴بیتی) یا یونیورسال را دانلود و روی گوشی باز کنید. حداقل اندروید ۱۰
(API 29)؛ اندروید ۷ تا ۹ پشتیبانی نمی‌شود.

### لایسنس و تشکر

کد خود IcyNG تحت **GPL-3.0** منتشر می‌شود ([LICENSE.md](LICENSE.md)).
هسته‌ها و کتابخانه‌های دیگران لایسنس خودشان را دارند و در
[CREDITS.md](CREDITS.md) و [NOTICES.md](NOTICES.md) نام برده شده‌اند.
