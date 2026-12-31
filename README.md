# IcyNG

<p align="center"><img src="docs/assets/IcyNG-icon-circle.png" width="120" alt="IcyNG icon"></p>

**English** · [فارسی](#فارسی)

**Telegram channel:** [t.me/IcyClient](https://t.me/IcyClient) · **Telegram bot:** [@IcyClientbot](https://t.me/IcyClientbot)

IcyNG is an original, open-source Android VPN client written in **Kotlin**
with its own blue-and-black identity: config list grouped
by subscription, one-tap connect, live stats, 16 languages (871 strings each): English, Persian (فارسی), Arabic, German, Spanish, French, Hindi, Italian, Japanese, Korean, Portuguese, Russian, Turkish, Urdu, Simplified Chinese and Traditional Chinese. Phone-default
language, RTL for fa/ar/ur, English digits. Original code, UI, texts and icons.

No configuration or subscription is embedded in the app: you import
your own configs/subscriptions at runtime, and they never leave your
device except to connect to the servers you chose.

## Features

- Protocols: VMess, VLESS, Shadowsocks, SOCKS, HTTP, Trojan,
  WireGuard, Hysteria2, MASQUE (Xray core); TUIC, AnyTLS, NaiveProxy,
  ShadowTLS (sing-box core); Aether profiles with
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
  in-app verified download + system installer)
- Widget, QS tile and notification with connect/disconnect/restart
- 16 languages x 871 strings, phone-default, manual choice kept;
  light/dark/system appearance
- Programming language: Kotlin; minimum Android 7.0 (API 24)
- Current development line: v3.04. The latest published build is a
  pre-release; it is not the final release.

## Install (APK)

When a release is published, download the arm64-v8a APK or the
universal APK from the Releases page. Development candidates are unpublished until they pass the full
phone-test gate. Open it on
your phone. Minimum Android 7.0 (API 24). Then import your own
subscription/config inside the app.

## Build from source

Run every build command from the repository root (the folder
inside that directory (the folder containing `fetch-cores.sh`,
`build-manual.sh` and `app/`).

Requirements: JDK 17, Android SDK (platform 36, build-tools 36).

```bash
# 1) Fetch the cores + ZXing (pinned, SHA-256 verified):
bash fetch-cores.sh
#    - ZXing core 3.5.3 -> app/libs/zxing-core.jar
#    (see CREDITS.md / NOTICES.md for versions + SHA-256):
#    - patterniha AndroidLibXrayLite v26.12.30 -> app/libs/libv2ray.aar
#    - CluvexStudio Aether v2.5.0 Android tarball -> extract per-ABI
#      libaether.so / libpsiphon.so into
#      app/src/main/jniLibs/<abi>/ (no x86 build exists upstream)
#    - SagerNet sing-box v1.14.12 official Android tarballs -> per-ABI
#      libsingbox.so into app/src/main/jniLibs/<abi>/
# 2) Build with Gradle (normal path):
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
[LICENSE](LICENSE). Third-party cores/libraries keep their own
licenses and are credited in [CREDITS.md](CREDITS.md),
[NOTICES.md](NOTICES.md) and [NOTICE](NOTICE).

---

## فارسی

**کانال تلگرام:** [t.me/IcyClient](https://t.me/IcyClient) · **بات تلگرام:** [@IcyClientbot](https://t.me/IcyClientbot)

IcyNG یک کلاینت VPN اندرویدی متن‌باز و اورجینال با زبان برنامه‌نویسی **Kotlin**
و هویت اختصاصی آبی و مشکی است: لیست کانفیگ گروه‌بندی‌شده
بر اساس اشتراک، اتصال با یک ضربه، آمار زنده، فارسی راست‌به‌چپ و
انگلیسی چپ‌به‌راست و 16 زبان کامل. کد، رابط کاربری، متن‌ها و آیکن‌ها اصیل‌اند.

هیچ کانفیگ یا اشتراکی داخل برنامه نیست؛ کانفیگ و اشتراک خودتان را
داخل برنامه وارد می‌کنید.

### قابلیت‌ها

- پروتکل‌ها: VMess، ‏VLESS، ‏Shadowsocks، ‏SOCKS، ‏HTTP، ‏Trojan،
  ‏WireGuard، ‏Hysteria2، ‏MASQUE (هسته Xray)؛ ‏TUIC، ‏AnyTLS،
  ‏NaiveProxy، ‏ShadowTLS (هسته sing-box)؛ پروفایل‌های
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
- بررسی به‌روزرسانی در «درباره»: دانلود درون‌برنامه‌ای با بررسی
  SHA-256 و امضا، سپس نصب‌کننده سیستم (نصب خاموش هرگز)
- ویجت، کاشی تنظیمات سریع و نوتیفیکیشن با اتصال/قطع/ری‌استارت
- 16 زبان × 871 رشته، زبان پیش‌فرض گوشی؛ ظاهر روشن/تیره/سیستم
- زبان برنامه‌نویسی Kotlin؛ حداقل اندروید 7.0 (API 24)
- خط توسعه فعلی v3.04 است؛ آخرین نسخه منتشرشده پیش‌انتشار است و نهایی نیست.

### نصب

از صفحه [Releases](../../releases) فایل arm64-v8a (بیشتر گوشی‌های
۶۴بیتی) یا یونیورسال را دانلود و روی گوشی باز کنید. حداقل اندروید ۷.

### لایسنس و تشکر

کد خود IcyNG تحت **GPL-3.0** منتشر می‌شود ([LICENSE](LICENSE)).
هسته‌ها و کتابخانه‌های دیگران لایسنس خودشان را دارند و در
[CREDITS.md](CREDITS.md) و [NOTICES.md](NOTICES.md) نام برده شده‌اند.
