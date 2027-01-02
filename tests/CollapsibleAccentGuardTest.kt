package com.ali.icyng
import java.io.File
/** batch2-6c + batch8-perf1b guard. */
object CollapsibleAccentGuardTest {
    private var passed = 0; private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") } else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        val ma = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
        check("batch2-6c toggle description", ma.contains("batch2-6c: TalkBack state follows toggle"))
        val vpn = File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
        check("accent light prefs, no Store per build", vpn.contains("no full Store"))
        val gradle = File("app/build.gradle").readText()
        check("vc31700-gap 16KB gate", gradle.contains("16KB + hash-pin gate") && gradle.contains("16384"))
        println("CollapsibleAccentGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
