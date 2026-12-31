# Contributing to IcyNG

Thanks for helping! IcyNG is GPL-3.0; by contributing you agree your
contribution is licensed under GPL-3.0.

## Ground rules

- **Original code only.** Do not copy code, UI, layouts, icons or texts
  from any other project. Feature *ideas* are welcome — reimplement them and credit the
  inspiration in CREDITS.md.
- **Every feature must be real.** No placeholder screens, dead controls
  or fake numbers. A feature appears in the app only when it works.
- **No secrets.** Never commit keystores, configs, subscriptions, tokens
  or personal server details. Tests use synthetic configs only.
- **All 16 languages (871 strings each).** Every user-visible string goes into
  all 16 `values*/strings.xml` files; English is the fallback, RTL is
  fa/ar/ur, and digits stay English/Latin.
- **Cores as libraries.** Third-party engines are used unmodified under
  their own licenses and listed in CREDITS.md / NOTICE.

## Development

JDK 17 + Android SDK platform 36, build-tools 36. Place `libv2ray.aar` (AndroidLibXrayLite) in
`app/libs/`, then `./gradlew assembleDebug`. Run `tests/run-tests.sh`
before opening a pull request and describe what you tested.

## مشارکت

کد اصیل بنویسید، از پروژه‌های دیگر کپی نکنید، برای هر متن هر 16 زبان را کامل کنید و هیچ کانفیگ یا کلید امضایی را commit
نکنید.
