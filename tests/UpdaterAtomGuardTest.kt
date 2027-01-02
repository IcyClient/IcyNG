package com.ali.icyng
object UpdaterAtomGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/Updater.kt").readText()
        check(src.contains("batch7-24"))
    }
}
