#!/usr/bin/env bash
# JVM tests (synthetic only). Usage: tests/run-tests.sh
set -euo pipefail
# kotlinc OOMs on this tree with the default heap (IR lowering,
# Profile.kt); -Xmx3g is the verified setting.
export JAVA_OPTS="${JAVA_OPTS:--Xmx3g}"
PROJ="$(cd "$(dirname "$0")/.." && pwd)"
JAVA="${JAVA:-$HOME/workspace/android-toolchain/jdk/bin/java}"
[ -x "$JAVA" ] || JAVA="$HOME/workspace/.tools/jdk17/bin/java"
[ -x "$JAVA" ] || JAVA="$(command -v java || true)"
[ -n "$JAVA" ] && [ -x "$JAVA" ] || { echo "error: java not found (set JAVA)" >&2; exit 1; }
if [ ! -f "$PROJ/app/libs/zxing-core.jar" ]; then
  echo "missing app/libs/zxing-core.jar - run fetch-cores.sh first" >&2
  exit 1
fi
KOTLINC_BIN="${KOTLINC:-}"
if [ -z "$KOTLINC_BIN" ]; then
  for c in "$PROJ/../toolchain/kotlinc/bin/kotlinc" \
           "$HOME/workspace/projects/icyng/toolchain/kotlinc/bin/kotlinc" \
           "$HOME/workspace/.scratch-toolchain/kotlinc/bin/kotlinc"; do
    [ -x "$c" ] && KOTLINC_BIN="$c" && break
  done
fi
[ -n "$KOTLINC_BIN" ] || KOTLINC_BIN="$(command -v kotlinc || true)"
[ -n "$KOTLINC_BIN" ] && [ -x "$KOTLINC_BIN" ] || { echo "error: kotlinc not found (set KOTLINC)" >&2; exit 1; }
KOTLIN_STDLIB_JAR="${KOTLIN_STDLIB:-$(dirname "$(dirname "$KOTLINC_BIN")")/lib/kotlin-stdlib.jar}"
[ -f "$KOTLIN_STDLIB_JAR" ] || { echo "error: kotlin-stdlib.jar not found (set KOTLIN_STDLIB)" >&2; exit 1; }
export JAVA_HOME="${JAVA_HOME:-$(dirname "$(dirname "$JAVA")")}"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
PURE="B64 CertGen FreeConfigs QrDecode Profile XrayConfig MiniJson Subscription Routing Health StoreData AntiDpi X25519 WarpKeys AetherEngine Updater GeoUpdate Theme Backup Organize AetherEditor ManualProfile ExitInfo Feedback SpeedTest EngineSocksGateway BindShim UnixSocket Hysteria1Engine HevTun CertPinCapture WebDav InstallLinkLogic"
SRCS=""
for n in $PURE; do SRCS="$SRCS $PROJ/app/src/main/java/com/ali/icyng/$n.kt"; done
# L10n has Android deps; compile a stub-free subset by excluding it and
# providing the pure resolve() via a tiny shim in the test output dir.
mkdir -p "$OUT/com/ali/icyng"
cat > "$OUT/com/ali/icyng/L10n.kt" <<'KT'
package com.ali.icyng
object L10n {
    const val SYSTEM: String = "system"
    const val FA: String = "fa"
    const val EN: String = "en"
    val SUPPORTED: Array<String> get() = arrayOf(
        "en", "fa", "ar", "ru", "tr")
    @JvmStatic fun canonical(tag: String?): String? {
        if (tag == null) return null
        val parts = tag.trim().lowercase(java.util.Locale.ROOT)
            .replace('_', '-').split('-').filter { it.isNotEmpty() }
        if (parts.isEmpty()) return null
        val primary = when (parts[0]) { "iw" -> "he"; "in" -> "id"; "ji" -> "yi"; else -> parts[0] }
        return if (SUPPORTED.contains(primary)) primary else null
    }
    @JvmStatic fun normalize(tag: String?): String {
        canonical(tag)?.let { return it }
        if (tag == null) return ""
        val primary = tag.trim().lowercase(java.util.Locale.ROOT)
            .replace('_', '-').substringBefore('-')
        return when (primary) { "iw" -> "he"; "in" -> "id"; "ji" -> "yi"; else -> primary }
    }
    @JvmStatic fun isSupported(tag: String?): Boolean = SUPPORTED.contains(normalize(tag))
    @JvmStatic fun isRtlCode(code: String?): Boolean =
        setOf("fa", "ar", "ur", "he").contains(normalize(code))
    @JvmStatic fun nativeName(code: String?): String = when (normalize(code)) {
        "fa" -> "فارسی"; "ar" -> "العربية"; "ur" -> "اردو"; "ru" -> "Русский"
        "es" -> "Español"; "de" -> "Deutsch"; "fr" -> "Français"; "tr" -> "Türkçe"
        "it" -> "Italiano"; "zh-CN" -> "简体中文"; "zh-TW" -> "繁體中文"; "pt" -> "Português"; "hi" -> "हिन्दी"; "ja" -> "日本語"
        "ko" -> "한국어"; else -> "English"
    }
    @JvmStatic fun preference(ctx: Any?): String = SYSTEM
    @JvmStatic fun setPreference(ctx: Any?, pref: String?) { }
    @JvmStatic fun bytes(ctx: Any?, raw: Long): String {
        val v = if (raw < 0L) 0L else raw
        return when {
            v < 1024L -> "$v B"
            v < 1024L * 1000L ->
                String.format(java.util.Locale.US, "%.1f KB", v / 1024.0)
            v < 1024L * 1024L * 1000L ->
                String.format(java.util.Locale.US, "%.1f MB", v / 1048576.0)
            v < 1024L * 1024L * 1024L * 1000L ->
                String.format(java.util.Locale.US, "%.2f GB", v / 1073741824.0)
            else -> String.format(java.util.Locale.US, "%.2f TB", v / 1099511627776.0)
        }
    }
    @JvmStatic fun speed(ctx: Any?, bytesPerSec: Long): String =
        bytes(ctx, bytesPerSec) + "/s"
    @JvmStatic fun duration(ctx: Any?, rawSec: Long): String {
        val sec = if (rawSec < 0L) 0L else rawSec
        return String.format(java.util.Locale.US, "%02d:%02d:%02d",
            sec / 3600, (sec % 3600) / 60, sec % 60)
    }
    @JvmStatic fun normalizeDigits(s: String?): String {
        if (s == null) return ""
        val sb = StringBuilder(s.length)
        for (ch in s) sb.append(when (ch) {
            in '\u06F0'..'\u06F9' -> ('0' + (ch - '\u06F0'))
            in '\u0660'..'\u0669' -> ('0' + (ch - '\u0660'))
            in '\uFF10'..'\uFF19' -> ('0' + (ch - '\uFF10'))
            else -> ch
        })
        return sb.toString()
    }
    @JvmStatic fun resolve(pref: String?, systemLanguage: String?): String =
        resolveList(pref, listOf(systemLanguage))
    @JvmStatic fun resolveList(pref: String?, systemLanguages: List<String?>?): String {
        val p = normalize(pref)
        if (SUPPORTED.contains(p)) return p
        if (systemLanguages != null) for (tag in systemLanguages) {
            val n = normalize(tag)
            if (SUPPORTED.contains(n)) return n
        }
        return EN
    }
}
KT
# AetherEngine entries materialization uses android.content.Context
# and the generated BuildConfig pin. JVM harness uses minimal
# compile-only stubs (android.jar would shadow JDK classes) and
# a test BuildConfig whose pin is empty, so a real start in JVM
# tests fails closed by name.
mkdir -p "$OUT/android/content/res"
cat > "$OUT/android/content/Context.kt" <<'KT'
package android.content
import android.content.res.AssetManager
open class Context {
    open val assets: AssetManager get() = AssetManager()
    open val applicationContext: Context get() = this
}
KT
cat > "$OUT/android/content/res/AssetManager.kt" <<'KT'
package android.content.res
import java.io.FileNotFoundException
import java.io.InputStream
open class AssetManager {
    open fun open(fileName: String): InputStream =
        throw FileNotFoundException(fileName)
}
KT
cat > "$OUT/com/ali/icyng/BuildConfig.kt" <<'KT'
package com.ali.icyng
object BuildConfig {
    const val PINNED_PSIPHON_ENTRIES_SHA256: String = ""
}
KT
"$KOTLINC_BIN" -Xbackend-threads=1 -jvm-target 17 -cp "$PROJ/app/libs/zxing-core.jar" -d "$OUT" $SRCS "$OUT/com/ali/icyng/L10n.kt" "$OUT/com/ali/icyng/BuildConfig.kt" "$OUT/android/content/Context.kt" "$OUT/android/content/res/AssetManager.kt" "$PROJ"/tests/*.kt
cd "$PROJ"
for f in "$PROJ"/tests/*Test.kt; do
  t="$(basename "$f" .kt)"
  [ "$t" = LanguageTest ] && continue
  echo "== $t =="
  if grep -q "^package" "$f"; then CLS="com.ali.icyng.$t"; else CLS="${t}Kt"; fi
  # -Djava.net.preferIPv4Stack=true: some execution environments
  # intercept the Java IPv6 loopback path, so socket tests never
  # reach the local server (vc31800 gateway diag); IPv4 loopback
  # is what the gateway binds. Harness only, no assertion change.
  "$JAVA" -Djava.net.preferIPv4Stack=true -Duser.home="$HOME" -cp "$OUT:$PROJ/app/libs/zxing-core.jar:$KOTLIN_STDLIB_JAR" "$CLS"
done
echo "== LanguageTest =="
"$JAVA" -Djava.net.preferIPv4Stack=true -Duser.home="$HOME" -cp "$OUT:$KOTLIN_STDLIB_JAR" com.ali.icyng.LanguageTest \
  "$PROJ/app/src/main/res/values/strings.xml" \
  "$PROJ/app/src/main/res/values-fa/strings.xml"
echo "ALL TESTS PASSED"
