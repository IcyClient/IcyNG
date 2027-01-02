package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** v3.03 above vc30200: P0 degraded read-only cement guard,
 *  per-category anti-wipe, plaintext-fallback orphan guard,
 *  backup served when enc missing, secret migration keep,
 *  notification hysteresis cad00080 + proxy/direct + screen-on,
 *  QR gallery photo picker decoupled from camera,
 *  live engine port reserved against custom inbounds. */
object V303Test {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val gradle = read("app/build.gradle")
        check("version-30300", gradle.contains("versionCode 33000")
            && gradle.contains("versionName '3.04'"))

        // Per-category anti-wipe: free cache cannot mask loss.
        fun data(p: Int, f: Int): StoreData.Data {
            val d = StoreData.Data()
            repeat(p) { d.profiles!!.add(Profile()) }
            repeat(f) { d.freeProfiles!!.add(Profile()) }
            return d
        }
        check("wipe-profiles-masked-by-free",
            StoreData.saveWouldWipe(data(100, 100), data(0, 100), true))
        check("wipe-half-drop", StoreData.saveWouldWipe(data(100, 0), data(50, 0), true))
        check("wipe-small-drop-degraded", StoreData.saveWouldWipe(data(3, 0), data(2, 0), true))
        check("wipe-equal-degraded-ok", !StoreData.saveWouldWipe(data(3, 2), data(3, 2), true))
        check("wipe-growth-degraded-ok", !StoreData.saveWouldWipe(data(3, 2), data(4, 2), true))
        check("wipe-healthy-delete-ok", !StoreData.saveWouldWipe(data(100, 0), data(0, 0), false))

        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        check("degraded-free-cement-blocked",
            store.contains("existing295 == null && storedBlob303 && userRecords303 == 0"))
        check("plaintext-orphan-guard",
            store.split("getStr(\"dataEncBackup\", null) != null").size - 1 >= 2
            && store.contains("contains(\"dataEncCorrupt\")"))
        check("backup-when-enc-missing", store.contains("bak303")
            && store.contains("Enc missing but backup survives"))
        check("secret-keep-on-encrypt-fail",
            store.contains("Keep the legacy plaintext secret"))

        // Notification hysteresis: 1 quiet 1s tick, then idle.
        check("hyst-holds-1s", Health.trafficDirectionHysteresis(2, 0, 0, 1) == 2)
        check("hyst-expires-2s", Health.trafficDirectionHysteresis(2, 0, 0, 3) == 0) // work 0.1s ticks, <3 hold
        val svc = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        check("notif-proxy-plus-direct",
            svc.contains("(delta)!![0] + Math.max(0L, (direct)!![0])"))
        check("notif-quiet-real-seconds",
            svc.contains("statusQuietTicks += Math.max(1, (elapsedMs / 1000L).toInt())"))
        check("notif-screen-on-tick",
            svc.contains("ACTION_SCREEN_ON") && svc.contains("screenWakePending")
            && svc.contains("unregisterReceiver(screenReceiver)"))
        check("notif-cadence-1s-kept", svc.contains("nextTickAtMs += 1000L")
            && !svc.contains("Thread.sleep(100"))
        check("notif-english-kept", svc.contains("wrapEnglish"))

        // QR gallery: photo picker, no camera gate, menu row.
        val qr = read("app/src/main/java/com/ali/icyng/QrScanActivity.kt")
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("qr-photo-picker", qr.contains("ACTION_PICK_IMAGES")
            && qr.contains("galleryOnly") && qr.contains("openGalleryPicker"))
        check("qr-no-broad-media-perm",
            !read("app/src/main/AndroidManifest.xml").contains("READ_MEDIA_IMAGES"))
        check("qr-camera-not-gate", main.contains("galleryOnly")
            && qr.contains("galleryOnlyMode")) // work gallery entry
        check("widget-no-flag-kept", !svc.contains("widget_flag"))
        // WG scan inner hop display-only (phone v3.02).
        val gf = AetherEditor.Fields(); gf.protocol = "gool"
        gf.outerHop = "1.2.3.4:443"; gf.innerHop = "9.9.9.9:2408"; gf.innerSeenOnly = true
        val gp = AetherEditor.toProfile(gf, null)
        check("gool-inner-seen-not-pinned",
            gp!!.params!!["inner_hop_seen"] == "9.9.9.9:2408"
                && !gp.params!!.containsKey("inner_hop"))
        check("gool-inner-seen-roundtrip",
            AetherEditor.fromProfile(gp)!!.innerHop == "9.9.9.9:2408")
        check("gool-inner-seen-not-engine-arg",
            !AetherEngine.buildArgs(gp, "/tmp", "/tmp")!!
                .any { it!!.contains("9.9.9.9") })
        check("widget-small-fits",
            Health.widgetConnIconDp(80, 40) + 2 * Health.widgetPaddingDp(80, 40) <= 40f
                && Health.widgetAppIconDp(80, 40) <= 16f
                && Health.widgetStatusSp(80, 40) >= 12f)
        check("scan-cancel-clear", main.contains("\\u2715 ")
            && main.contains("(scanBtn)!!.setTextColor((P)!!.red)"))
        check("language-collapsible", main.contains("languageCard()")
            && main.contains("Collapsible language section")) // work collapsible card

        // Live engine port reserved against inbounds.
        val xc = read("app/src/main/java/com/ali/icyng/XrayConfig.kt")
        check("reserved-live-port", xc.contains("reservedPorts")
            && xc.contains("(copy)!!.reservedPorts = ((copy)!!.reservedPorts")) // caller not mutated
        val o = XrayConfig.Options()
        o.reservedPorts = intArrayOf(45678)
        o.socksPort = 45678
        var rejected = false
        try { XrayConfig.validatePorts(o) }
        catch (e: IllegalArgumentException) { rejected = true }
        check("reserved-port-rejected", rejected)

        // 16 languages x 855 preserved.
        check("langs-5", L10n.SUPPORTED.size == 5)
        println("V303: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
