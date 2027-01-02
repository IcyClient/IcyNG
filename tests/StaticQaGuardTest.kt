package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** static-qa integration 12: open-state keeper. */
object StaticQaGuardTest {
    @JvmStatic fun main(a: Array<String?>?) {
        val m = String(Files.readAllBytes(Paths.get(
            "app/src/main/AndroidManifest.xml")), Charsets.UTF_8)
        check(m.contains("extractNativeLibs")) { "extract state" }
        println("StaticQaGuardTest passed=1 failed=0")
    }
}
