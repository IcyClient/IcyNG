package com.ali.icyng
import java.io.File
object RevokeMessageGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val s = File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
        check(s.contains("batch10-23"))
        check(s.contains("R.string.log_revoked"))
        val x = File("app/src/main/res/values/strings.xml").readText()
        check(x.contains("log_revoked"))
    }
}
