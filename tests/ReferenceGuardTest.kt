package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** reference 22 + notif 23-25. */
object ReferenceGuardTest {
    @JvmStatic fun main(a: Array<String?>?) {
        val s = String(Files.readAllBytes(Paths.get(
            "app/src/main/java/com/ali/icyng/Profile.kt")),
            Charsets.UTF_8)
        check(s.contains("equals(\"true\", true)")) { "ech alias" }
        println("ReferenceGuardTest passed=1 failed=0")
    }
}
