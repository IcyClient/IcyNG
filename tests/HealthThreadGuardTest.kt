package com.ali.icyng
object HealthThreadGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
        // fix2 defect 20 (stronger than batch2-32): health-thread
        // death must not fake Connected NOR leave the session
        // running unmonitored with only an error label. The
        // current monitor's death tears the session down
        // fail-closed; a stale monitor's death is ignored.
        check(src.contains("setUncaughtExceptionHandler"))
        check(src.contains("health thread died: "))
        check(src.contains("if (running && healthThread == t32)"))
        check(src.contains("healthMonitorDied((generation)!!.`get`()"))
        val body = src.substringAfter("private fun healthMonitorDied(gen: Int, detail: String) {")
            .substringBefore("/** Exit IP")
        check(body.contains("if (!running || gen != (generation)!!.`get`()) return"))
        check(body.contains("statusCode = ST_ERROR"))
        check(body.contains("stopAllIfCurrent(gen)"))
        check(body.contains("stopForeground(true)"))
        check(body.contains("stopSelf()"))
        println("HealthThreadGuardTest OK")
    }
}
