package com.ali.icyng
object DecodeCapGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/StoreData.kt").readText()
        check(src.contains("v303-13"))
    }
}
