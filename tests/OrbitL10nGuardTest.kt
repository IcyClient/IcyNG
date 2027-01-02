package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** batch11-19/20/21/22 source guards. */
object OrbitL10nGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)
    @JvmStatic fun main(a: Array<String?>?) {
        check("l10n-null-ctx-system", L10n.preference(null) == "system")
        L10n.setPreference(null, "fa")
        check("l10n-null-set-noop", true)
        val orbit = read(
            "app/src/main/java/com/ali/icyng/OrbitView.kt")
        check("orbit-min-48dp", orbit.contains("48 * density"))
        check("orbit-progress-reset",
            orbit.contains("state == 1 || state == 3"))
        check("orbit-palette-fallback",
            orbit.contains("Theme.palette(false)"))
        println("OrbitL10nGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
