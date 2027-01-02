package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** scan-ui + next batch. */
object ScanNextGuardTest {
    @JvmStatic fun main(a: Array<String?>?) {
        fun read(f: String) = String(Files.readAllBytes(
            Paths.get("app/src/main/java/com/ali/icyng/$f")),
            Charsets.UTF_8)
        check(read("IcyVpnService.kt").contains("VISIBILITY_PRIVATE"))
        check(read("IcyVpnService.kt").contains("(name ?: \"\")"))
        println("ScanNextGuardTest passed=2 failed=0")
    }
}
