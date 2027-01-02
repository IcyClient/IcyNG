package com.ali.icyng
object ChainSelfGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/Store.kt").readText()
        check(src.contains("batch2-28"))
    }
}
