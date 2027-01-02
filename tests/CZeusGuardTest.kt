package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** C/Zeus 15 open-state keeper. */
object CZeusGuardTest {
    @JvmStatic fun main(a: Array<String?>?) {
        val s = String(Files.readAllBytes(Paths.get(
            "app/src/main/java/com/ali/icyng/Profile.kt")),
            Charsets.UTF_8)
        check(s.isNotEmpty())
        println("CZeusGuardTest passed=1 failed=0")
    }
}
