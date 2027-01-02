package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** qa v3.03: phone P0 (configs wiped again, theme change not
 *  seen) + qa-fixed2 basis re-merge guards. */
object V303QaTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)
    private fun data(p: Int, f: Int): StoreData.Data {
        val d = StoreData.Data()
        repeat(p) { d.profiles!!.add(Profile.parse(
            "vless://11111111-1111-1111-1111-111111111111@p$it.example.com:443?security=tls#p$it")) }
        repeat(f) { d.freeProfiles!!.add(Profile.parse(
            "vless://11111111-1111-1111-1111-111111111111@f$it.example.com:443?security=tls#f$it")) }
        return d
    }

    @JvmStatic fun main(a: Array<String?>?) {
        check("richer-recovery-empty-main",
            StoreData.richerRecovery(data(0, 50), data(3, 0)))
        check("richer-recovery-not-when-main-rich",
            !StoreData.richerRecovery(data(3, 0), data(3, 0)))
        check("richer-recovery-dropped-main",
            StoreData.richerRecovery(data(1, 0).apply { droppedRecords = 2 }, data(3, 0)))
        check("richer-recovery-empty-recovery",
            !StoreData.richerRecovery(data(0, 0), data(0, 9)))
        check("rotate-prev-empty-over-rich-blocked",
            !StoreData.rotatePrevAllowed(data(0, 0), data(2, 0)))
        check("rotate-prev-rich-ok",
            StoreData.rotatePrevAllowed(data(2, 0), data(3, 0)))
        check("rotate-prev-empty-over-empty-ok",
            StoreData.rotatePrevAllowed(data(0, 0), data(0, 0)))
        val book = data(0, 20); book.selectedId = "x"
        check("empty-save-bookkeeping-blocked",
            StoreData.emptySaveBlocked(true, book, false)
                && StoreData.emptySaveBlocked(false, book, true)
                && !StoreData.emptySaveBlocked(false, book, false))
        check("core-count-excludes-free", StoreData.userCoreCount(book) == 0)
        check("wipe-dropped-empty-next",
            StoreData.saveWouldWipe(data(0, 5).apply { droppedRecords = 4 }, data(0, 5), false))
        check("roundtrip-ok", StoreData.roundTripOk(data(3, 2)))
        check("roundtrip-empty-ok", StoreData.roundTripOk(data(0, 0)))
        val main = mutableMapOf<String?, Any?>("appearance" to "dark", "fontSize" to "large")
        val bak = mutableMapOf<String?, Any?>("appearance" to "dark", "theme" to "violet")
        check("restore-missing-theme-equal-count",
            StoreData.shouldRestoreSettings(main, bak))
        check("restore-none-when-complete",
            !StoreData.shouldRestoreSettings(bak, bak))
        check("dynamic-all-themes",
            Theme.dynamicApplies("blue", true, 34)
                && Theme.dynamicApplies(null, true, 34)
                && Theme.dynamicApplies("violet", true, 34)
                && Theme.dynamicApplies("amoled", true, 34)
                && !Theme.dynamicApplies("blue", false, 34)
                && !Theme.dynamicApplies("blue", true, 30))
        check("theme-palette-differs",
            Theme.palette("violet", true)!!.primary != Theme.palette("blue", true)!!.primary)
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        check("store-richer-recovery-wired",
            store.contains("richerRecovery(d, rec303)")
                && store.contains("rotatePrevAllowed")
                && store.contains("roundTripOk(d)")
                && store.contains("bakGuard303"))
        val mainKt = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("theme-dynamic-and-commit-wired",
            mainKt.contains("Theme.dynamicApplies")
                && mainKt.contains("setStrCommit(\"theme\"")
                && mainKt.contains("setStrCommit(\"appearance\""))
        val svc = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        check("notif-dynamic-blue-only", svc.contains("Theme.dynamicApplies"))
        val rich = data(2, 0); rich.selectedId = "p1"
        rich.perApp!!.packages!!.add("com.example")
        val stripped = data(2, 0)
        check("wipe-perapp-selected-loss",
            StoreData.saveWouldWipe(rich, stripped, true)
                && !StoreData.saveWouldWipe(rich, stripped, false))
        val gp = Profile(); gp.protocol = "aether"; gp.address = "1.2.3.4"; gp.port = 0
        gp.params!!.put("protocol", "gool")
        gp.params!!.put("inner_hop_seen", "9.9.9.9:2408")
        check("inner-seen-not-exported",
            !(gp.toLink() ?: "").contains("9.9.9.9")
                && !(StoreData.profileJson(gp) ?: "").contains("9.9.9.9"))
        val o = XrayConfig.Options(); o.reservedPorts = intArrayOf(45678)
        val c = XrayConfig.shallowCopy(o)!!
        check("reserved-ports-copied", c.reservedPorts.contains(45678))
        val o2 = XrayConfig.Options()
        try { XrayConfig.buildSocksHop(45679, o2) } catch (ignored: Throwable) { }
        check("buildsockshop-no-caller-mutate", o2.reservedPorts.isEmpty())
        val qr = read("app/src/main/java/com/ali/icyng/QrScanActivity.kt")
        check("qr-galleryonly-no-camera",
            qr.contains("galleryOnly303") && qr.contains("ACTION_GET_CONTENT"))
        println("RESULT $passed/${passed + failed}")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
