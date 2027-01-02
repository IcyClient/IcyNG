# Contributing to IcyNG

Thanks for helping! IcyNG is GPL-3.0; by contributing you agree your
contribution is licensed under GPL-3.0.

## Ground rules

- **Original code only.** Do not copy code, UI, layouts, icons or texts
  from WhiteDNS, ZedSecure, ArasClient, Hiddify or any other
  project. Feature *ideas* are welcome — reimplement them and credit the
  inspiration in CREDITS.md.
- **Every feature must be real.** No placeholder screens, dead controls
  or fake numbers. A feature appears in the app only when it works.
- **No secrets.** Never commit keystores, configs, subscriptions, tokens
  or personal server details. Tests use synthetic configs only.
- **All 5 languages (fa/en/ar/tr/ru).** Every user-visible string goes into every
  `values*/strings.xml`, English and Persian included.
- **Cores as libraries.** Third-party engines are used unmodified under
  their own licenses and listed in CREDITS.md / NOTICE.md.

## Development

JDK 17 + Android SDK platform 37.1, build-tools 37.0.0, Go 1.26.4
(Go 1.20.14 for Hysteria v1), git and Android NDK r26d
(ANDROID_NDK_HOME set). Build the self-built native cores first
(`tools/build-psiphon-16kb.sh`, `tools/build-bindshim.sh` with
Go 1.26.4; `tools/build-hysteria1.sh` with Go 1.20.14), then fetch
the pinned cores (`fetch-cores.sh`; see README), then
`./gradlew assembleDebug`. Run `tests/run-tests.sh`
before opening a pull request and describe what you tested.

## مشارکت

کد اصیل بنویسید، از پروژه‌های دیگر کپی نکنید، برای هر متن هر دو زبان
فارسی و انگلیسی را کامل کنید و هیچ کانفیگ یا کلید امضایی را commit
نکنید.
