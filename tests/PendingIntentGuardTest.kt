package com.ali.icyng

import java.io.File

/** batch10-31: tile/notification PendingIntents distinct. */
object PendingIntentGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val tile = File("app/src/main/java/com/ali/" +
            "icyng/IcyTileService.kt").readText()
        val svc = File("app/src/main/java/com/ali/" +
            "icyng/IcyVpnService.kt").readText()
        val ok = tile.contains("TILE_OPEN") &&
            svc.contains("NOTIF_OPEN")
        println("PendingIntentGuardTest passed=" +
            (if (ok) 1 else 0) + " failed=" +
            (if (ok) 0 else 1))
        if (!ok) kotlin.system.exitProcess(1)
    }
}
