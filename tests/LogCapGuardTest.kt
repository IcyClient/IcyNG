package com.ali.icyng

/** batch8-privacy-9: log entries capped. */
object LogCapGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val big = "x".repeat(5000)
        val capped = Health.capLog(big)!!
        val ok = capped.length == 2001 &&
            Health.capLog("hi") == "hi" &&
            Health.capLog(null) == ""
        println("LogCapGuardTest passed=" +
            (if (ok) 1 else 0) + " failed=" +
            (if (ok) 0 else 1))
        if (!ok) kotlin.system.exitProcess(1)
    }
}
