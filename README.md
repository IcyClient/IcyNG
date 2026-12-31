# IcyNG

<p align="center"><img src="docs/assets/IcyNG-icon-circle.png" width="120" alt="IcyNG icon"></p>

**English** · [فارسی](#فارسی)

**Telegram:** [Channel](https://t.me/IcyClient) · [Bot](https://t.me/IcyClientbot)

IcyNG is an original, open-source Android VPN client written in Kotlin, with a blue-and-black identity and 16 complete languages.

No config or subscription is embedded. Import your own; it stays on your device except for connecting to your chosen servers.

## Features

- Xray, sing-box, Aether and Psiphon engines
- VMess, VLESS, Trojan, Shadowsocks, SOCKS, HTTP, WireGuard, Hysteria2, MASQUE, TUIC, AnyTLS, NaiveProxy and ShadowTLS
- Links, subscriptions, QR, clipboard, files and manual configs
- One-tap connect, real-delay ping, live speed and traffic
- Routing, DNS, per-app proxy, fragment, kill switch and LAN sharing
- Encrypted backup/restore, widget, quick-settings tile and notification
- 16 languages × 871 strings; phone-default language; RTL for Persian, Arabic and Urdu
- Minimum Android 7.0 (API 24)

Current development line: **v3.04**. Published builds marked pre-release are test builds, not final.

## Install

Download the APK for your device from [Releases](https://github.com/fittxni/IcyNG/releases), install it, then import your own config or subscription.

## Build

Requirements: JDK 17 and Android SDK platform 36 / build-tools 36.

```bash
bash fetch-cores.sh
./gradlew assembleRelease
```

Cores are pinned and SHA-256 verified. See [CREDITS.md](CREDITS.md) and [NOTICES.md](NOTICES.md).

## License

IcyNG: [GPL-3.0](LICENSE). Third-party cores keep their own licenses.

---

## فارسی

[English](#icyng) · **فارسی**

**تلگرام:** [کانال](https://t.me/IcyClient) · [بات](https://t.me/IcyClientbot)

IcyNG یک کلاینت VPN اندرویدی متن‌باز و اورجینال با زبان Kotlin، هویت آبی‌ومشکی و 16 زبان کامل است.

هیچ کانفیگ یا اشتراکی داخل برنامه نیست. کانفیگ خودتان را وارد می‌کنید و فقط برای اتصال به سرور انتخابی شما استفاده می‌شود.

### امکانات

- هسته‌های Xray، sing-box، Aether و Psiphon
- پروتکل‌های VMess، VLESS، Trojan، Shadowsocks، SOCKS، HTTP، WireGuard، Hysteria2، MASQUE، TUIC، AnyTLS، NaiveProxy و ShadowTLS
- لینک، اشتراک، QR، کلیپ‌بورد، فایل و ساخت دستی کانفیگ
- اتصال با یک ضربه، پینگ واقعی، سرعت و ترافیک زنده
- مسیریابی، DNS، پروکسی هر برنامه، fragment، کلید قطع اضطراری و اشتراک‌گذاری LAN
- پشتیبان و بازیابی رمزگذاری‌شده، ویجت، کاشی تنظیمات سریع و نوتیفیکیشن
- 16 زبان × 871 رشته؛ زبان پیش‌فرض گوشی؛ راست‌به‌چپ برای فارسی، عربی و اردو
- حداقل اندروید 7.0 (API 24)

خط توسعه فعلی **v3.04** است. نسخه‌های pre-release آزمایشی‌اند و نهایی نیستند.

### نصب

APK مناسب گوشی را از [Releases](https://github.com/fittxni/IcyNG/releases) دانلود و نصب کنید، سپس کانفیگ یا اشتراک خودتان را وارد کنید.

### بیلد

نیازمند JDK 17 و Android SDK platform 36 / build-tools 36:

```bash
bash fetch-cores.sh
./gradlew assembleRelease
```

هسته‌ها ثابت و با SHA-256 بررسی می‌شوند. جزئیات در [CREDITS.md](CREDITS.md) و [NOTICES.md](NOTICES.md) است.

### لایسنس

IcyNG تحت [GPL-3.0](LICENSE) است. هسته‌های دیگران لایسنس خودشان را دارند.
