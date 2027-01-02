package com.ali.icyng

import java.io.File

/** batch10-33: tg:// pinned to official Telegram. */
object TelegramIntentGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = File("app/src/main/java/com/ali/" +
            "icyng/MainActivity.kt").readText()
        val bad = src.lines().filter {
            it.contains("tg://") &&
            !it.contains("org.telegram.messenger") }
        val ok = bad.isEmpty() &&
            src.contains("org.telegram.messenger")
        println("TelegramIntentGuardTest passed=" +
            (if (ok) 1 else 0) + " failed=" +
            (if (ok) 0 else 1))
        if (!ok) kotlin.system.exitProcess(1)
    }
}
