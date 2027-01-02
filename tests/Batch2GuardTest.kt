package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** batch2 assigned 1-10,12-32. */
object Batch2GuardTest {
    @JvmStatic fun main(a: Array<String?>?) {
        val s = String(Files.readAllBytes(Paths.get(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")),
            Charsets.UTF_8)
        check(s.contains("getBool(\"dynamicColor\", false)"))
        val l10n = String(Files.readAllBytes(Paths.get(
            "app/src/main/java/com/ali/icyng/L10n.kt")),
            Charsets.UTF_8)
        check(l10n.contains("const val FA: String = \"fa\"") &&
            l10n.contains("setOf(\"fa\", \"ar\")") &&
            !l10n.contains("\"ur\""))
        println("Batch2GuardTest passed=2 failed=0")
    }
}
