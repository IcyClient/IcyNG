package com.ali.icyng
object TlsImportGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/Profile.kt").readText()
        check(src.contains("batch7-11"))
    }
}
