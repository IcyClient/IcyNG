package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** v303-next assigned items. */
object V303NextGuardTest {
    @JvmStatic fun main(a: Array<String?>?) {
        val s = String(Files.readAllBytes(Paths.get(
            "app/src/main/java/com/ali/icyng/IcyVpnService.kt")),
            Charsets.UTF_8)
        check(s.contains("u202a")) { "bidi strip" }
        println("V303NextGuardTest passed=1 failed=0")
    }
}
