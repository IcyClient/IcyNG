#!/usr/bin/env bash
# JVM tests (synthetic only). Usage: tests/run-tests.sh
set -euo pipefail
PROJ="$(cd "$(dirname "$0")/.." && pwd)"
JAVAC="${JAVAC:-$HOME/workspace/android-toolchain/jdk/bin/javac}"
JAVA="${JAVA:-$HOME/workspace/android-toolchain/jdk/bin/java}"
OUT="$(mktemp -d)"
PURE="B64 CertGen FreeConfigs QrDecode Profile XrayConfig MiniJson Subscription Routing Health StoreData AntiDpi X25519 WarpKeys AetherEngine Updater GeoUpdate Theme Backup Organize SingBoxEngine AetherEditor ManualProfile ExitInfo"
SRCS=""
for n in $PURE; do SRCS="$SRCS $PROJ/app/src/main/java/com/ali/icyng/$n.java"; done
# L10n has Android deps; compile a stub-free subset by excluding it and
# providing the pure resolve() via a tiny shim in the test output dir.
mkdir -p "$OUT/com/ali/icyng"
cat > "$OUT/com/ali/icyng/L10n.java" <<'JAVA'
package com.ali.icyng;
public final class L10n {
    public static final String SYSTEM = "system";
    public static final String FA = "fa";
    public static final String EN = "en";
    private L10n() {}
    public static String resolve(String pref, String systemLanguage) {
        if (FA.equals(pref)) return FA;
        if (EN.equals(pref)) return EN;
        if (systemLanguage != null && systemLanguage.toLowerCase(java.util.Locale.ROOT).startsWith(FA)) return FA;
        return EN;
    }
}
JAVA
"$JAVAC" -encoding UTF-8 -cp "$PROJ/app/libs/zxing-core.jar" -d "$OUT" $SRCS "$OUT/com/ali/icyng/L10n.java" "$PROJ"/tests/*.java
for t in SecurityTest ParserTest ProtocolsTest DataTest RoutingTest AetherTest EngineTest UpdateTest BackupTest OrganizeTest ThemeTest SingBoxTest JsonImportTest AetherEditorTest ManualProfileTest ExitInfoTest QrTest FreeConfigsTest V219Test V220P0Test V220ScanTest V221Test V222Test V223Test V224Test V225Test V226Test V227Test V228Test V229Test V230Test V231Test V232Test V233Test V234Test V235Test V236Test V237Test V238Test V239Test V240Test V241Test V242RoutingTest V242LifecycleTest V243Test V244ATest V244BTest V245Test V246Test V247Test V248Test V249Test V250Test V251Test V252Test V253Test V254Test V255Test V256Test V257Test V258Test V259Test V260Test V261Test V262AdultTest; do
  echo "== $t =="
  "$JAVA" -cp "$OUT:$PROJ/app/libs/zxing-core.jar" "com.ali.icyng.$t"
done
echo "== LanguageTest =="
"$JAVA" -cp "$OUT" com.ali.icyng.LanguageTest \
  "$PROJ/app/src/main/res/values/strings.xml" \
  "$PROJ/app/src/main/res/values-fa/strings.xml"
echo "ALL TESTS PASSED"
