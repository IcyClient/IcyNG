package com.ali.icyng
object FilterCapGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/StoreData.kt").readText()
        check(src.contains("v303-6"))
    }
}
