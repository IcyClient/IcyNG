# IcyNG

<p align="center"><img src="docs/assets/IcyNG-icon-circle.png" width="120" alt="IcyNG icon"></p>

**English** · [فارسی](#فارسی)

**Telegram channel:** [t.me/IcyClient](https://t.me/IcyClient)

IcyNG is an original, open-source Android VPN client with its own blue-and-black identity: config list grouped by subscription, one-tap connect, live stats, Persian-first RTL with full English LTR. Original code and icons.

No configuration or subscription is embedded in the app: you import your own configs/subscriptions at runtime, and they never leave your device except to connect to the servers you chose.

## Features

- Protocols: VMess, VLESS, Shadowsocks, SOCKS, HTTP, Trojan, WireGuard, Hysteria2, MASQUE (Xray core); TUIC, AnyTLS, NaiveProxy, ShadowTLS (sing-box core); Aether profiles with WireGuard / MASQUE / WARP-in-WARP transports (CluvexStudio Aether core, see [docs/AETHER.md](docs/AETHER.md))
- Import: single links (vmess://, vless://, ss://, trojan://, wireguard://, hysteria2://, tuic://, anytls://, naive://, shadowtls://, aether://), subscription URLs (incl. auto-detect, headers), QR scan, file import, clipboard
- One-tap connect, live up/down speed + session traffic, ping test (TCP / real-delay), TCP + UDP latency
- Routing rules, DNS settings, mux/fragment, sniffing, IPv6, allow-insecure, uTLS fingerprint
- Fragmentation profiles (TLS fragmentation / TCP segmentation, custom chunk sizes, delays, SNI split)
- Per-app proxy, LAN sharing, socks/http inbound ports, fake-DNS, domain strategy, custom outbound JSON
- Night mode, custom theme color, QR share, rename / remark, multi-select delete, config backup & restore
- Persian (RTL) and English (LTR), both complete

## Aether core

Aether profiles are supported through the CluvexStudio Aether core (WireGuard / MASQUE / WARP-in-WARP transports). The Aether core binary is not committed to this repository: `scripts/fetch-aether.sh` (Linux/macOS) or `scripts/fetch-aether.ps1` (Windows) downloads it at build time. See [docs/AETHER.md](docs/AETHER.md) for details.

## Install

Download the APK from [Releases](https://github.com/fittxni/IcyNG/releases) and install it (allow install from unknown sources if Android asks). Then import your own configs/subscriptions. No config is included in the app.

## Build

Run Gradle from the repository root (the folder containing `gradlew`):

```bash
./gradlew :app:assembleDebug
```

`scripts/fetch-aether.sh` (Linux/macOS) or `scripts/fetch-aether.ps1` (Windows) fetches the CluvexStudio Aether core binary, which is not committed to this repo. See [docs/BUILDING.md](docs/BUILDING.md) for details.

## License

GPL-3.0 — see [LICENSE](LICENSE). Bundled cores keep their own licenses: Xray-core (MPL-2.0), sing-box (GPL-3.0), Aether (MIT); see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

---

## فارسی

[English](#icyng) · **فارسی**

**کانال تلگرام:** [t.me/IcyClient](https://t.me/IcyClient)

IcyNG یک کلاینت VPN اندرویدی متن‌باز و اورجینال با هویت آبی-مشکی خودش است: لیست کانفیگ گروه‌بندی‌شده بر اساس اشتراک، اتصال با یک ضربه، آمار زنده، فارسی راست‌به‌چپ و انگلیسی کامل چپ‌به‌راست. کد و آیکون‌ها اورجینال هستند.

هیچ کانفیگ یا اشتراکی داخل اپ جاسازی نشده است: کانفیگ‌ها و اشتراک‌های خودتان را وارد می‌کنید و آن‌ها از دستگاه‌تان خارج نمی‌شوند مگر برای اتصال به سرورهایی که خودتان انتخاب کرده‌اید.

### امکانات

- پروتکل‌ها: VMess، VLESS، Shadowsocks، SOCKS، HTTP، Trojan، WireGuard، Hysteria2، MASQUE (هسته Xray)؛ TUIC، AnyTLS، NaiveProxy، ShadowTLS (هسته sing-box)؛ پروفایل‌های Aether با ترابردهای WireGuard / MASQUE / WARP-in-WARP (هسته Aether از CluvexStudio، نگاه کنید به [docs/AETHER.md](docs/AETHER.md))
- وارد کردن: لینک تکی (vmess://، vless://، ss://، trojan://، wireguard://، hysteria2://، tuic://، anytls://، naive://، shadowtls://، aether://)، لینک اشتراک (تشخیص خودکار، هدرها)، اسکن QR، وارد کردن از فایل، کلیپ‌بورد
- اتصال با یک ضربه، سرعت زنده آپلود/دانلود و ترافیک نشست، تست پینگ (TCP / تأخیر واقعی)، تأخیر TCP + UDP
- قوانین مسیریابی، تنظیمات DNS، mux/fragment، sniffing، IPv6، allow-insecure، اثر انگشت uTLS
- پروفایل‌های fragmentation (تکه‌تکه‌سازی TLS / بخش‌بندی TCP، اندازه قطعه دلخواه، تأخیرها، تقسیم SNI)
- پروکسی به‌ازای هر اپ، اشتراک‌گذاری LAN، پورت‌های ورودی socks/http، fake-DNS، استراتژی دامنه، JSON خروجی دلخواه
- حالت شب، رنگ تم دلخواه، اشتراک‌گذاری QR، تغییر نام / یادداشت، حذف چندتایی، پشتیبان‌گیری و بازیابی کانفیگ
- فارسی (راست‌به‌چپ) و انگلیسی (چپ‌به‌راست)، هر دو کامل

### هسته Aether

پروفایل‌های Aether از طریق هسته Aether از CluvexStudio پشتیبانی می‌شوند (ترابردهای WireGuard / MASQUE / WARP-in-WARP). باینری هسته Aether در این مخزن قرار ندارد: اسکریپت `scripts/fetch-aether.sh` (لینوکس/مک) یا `scripts/fetch-aether.ps1` (ویندوز) آن را هنگام بیلد دانلود می‌کند. برای جزئیات نگاه کنید به [docs/AETHER.md](docs/AETHER.md).

### نصب

فایل APK را از [Releases](https://github.com/fittxni/IcyNG/releases) دانلود و نصب کنید (اگر اندروید پرسید، نصب از منابع ناشناخته را اجازه دهید). سپس کانفیگ‌ها و اشتراک‌های خودتان را وارد کنید. هیچ کانفیگی داخل اپ نیست.

### بیلد

Gradle را از ریشه مخزن (پوشه‌ای که `gradlew` در آن است) اجرا کنید:

```bash
./gradlew :app:assembleDebug
```

اسکریپت `scripts/fetch-aether.sh` (لینوکس/مک) یا `scripts/fetch-aether.ps1` (ویندوز) باینری هسته Aether از CluvexStudio را دریافت می‌کند که در این مخزن قرار ندارد. برای جزئیات نگاه کنید به [docs/BUILDING.md](docs/BUILDING.md).

### لایسنس

GPL-3.0 — نگاه کنید به [LICENSE](LICENSE). هسته‌های همراه لایسنس خودشان را دارند: Xray-core (MPL-2.0)، sing-box (GPL-3.0)، Aether (MIT)؛ نگاه کنید به [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
