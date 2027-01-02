package com.ali.icyng

/** Reaudit 34: warnText(fa,en)/explain("...") hardcoded
 *  bilingual text is removed from MainActivity. Every such
 *  warning/explanation is now a localized string resource
 *  (hc_* keys, present in all 16 languages -- completeness
 *  itself is guarded by V297LangTest) reached through
 *  getString(R.string.hc_*) / explainRes(R.string.hc_*).
 *  This guard fails if hardcoded warn/explain text returns
 *  or an hc_* reference loses its resource definition. */
object WarnTextGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")
            .readText()
        // No hardcoded warn/explain entry points remain
        // (the reaudit-34 removal note is the only mention).
        check(!src.contains("fun warnText")) {
            "warnText() hardcoded text returned" }
        check(!Regex("\\bexplain\\s*\\(\\s*\"")
            .containsMatchIn(src)) {
            "explain(\"...\") hardcoded text returned" }
        check(!Regex("\\bwarnText\\s*\\(\\s*\"")
            .containsMatchIn(src)) {
            "warnText(\"...\") hardcoded text returned" }
        check(src.contains("warnText(fa,en) removed (reaudit 34)")) {
            "reaudit 34 removal marker missing" }
        check(src.contains("fun explainRes(resId: Int)")) {
            "explainRes resource path missing" }
        // Every hc_* key referenced from MainActivity is
        // defined in values/strings.xml and values-fa, and
        // no defined hc_* key is orphaned.
        val used = Regex("R\\.string\\.(hc_\\d+)")
            .findAll(src).map { it.groupValues[1] }.toSet()
        fun defined(path: String): Set<String> =
            Regex("<string name=\"(hc_\\d+)\">")
                .findAll(java.io.File(path).readText())
                .map { it.groupValues[1] }.toSet()
        val en = defined("app/src/main/res/values/strings.xml")
        val fa = defined(
            "app/src/main/res/values-fa/strings.xml")
        check(used.isNotEmpty() && used.size >= 84) {
            "hc_* references shrank: ${used.size}" }
        check(used == en) {
            "hc_* used/defined mismatch: " +
                "used-only=${used - en} defined-only=${en - used}" }
        check(en == fa) {
            "hc_* en/fa mismatch: en-only=${en - fa} " +
                "fa-only=${fa - en}" }
        println("PASS WarnTextGuardTest hc=${used.size}")
    }
}
