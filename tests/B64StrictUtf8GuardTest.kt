package com.ali.icyng

/** batch9-46: invalid UTF-8 base64 rejected. */
object B64StrictUtf8GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        var passed = 0; var failed = 0
        fun check(n: String, c: Boolean) {
            if (c) passed++ else { failed++
                println("FAIL: " + n) }
        }
        // "//8=" is bytes FF FF, invalid UTF-8.
        check("invalid rejected",
            Profile.b64DecodeToString("//8=") == null)
        check("valid kept",
            Profile.b64DecodeToString("aGk=") == "hi")
        println("B64StrictUtf8GuardTest passed=" + passed +
            " failed=" + failed)
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
