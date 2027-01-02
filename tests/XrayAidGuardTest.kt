package com.ali.icyng
import java.io.File
object XrayAidGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val s = File("app/src/main/java/com/ali/icyng/Profile.kt").readText()
        check(s.contains("aid"))
        check(s.contains("MiniJson.lng(u, \"aid\""))
    }
}
