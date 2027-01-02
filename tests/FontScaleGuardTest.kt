package com.ali.icyng
object FontScaleGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
        val body = src.substringAfter("internal open fun fontScale(): Float {")
            .substringBefore("internal open fun font(bold: Boolean)")
        check(body.contains("Math.min(1.5f, Math.max(0.85f, sys5)) / sys5"))
        check(!src.contains("\"fontSize\""))
        check(!src.contains("\"fontFamily\""))
        println("FontScaleGuardTest OK")
    }
}
