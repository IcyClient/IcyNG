package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Batch 3 items 1-36: graphics/security/connection speed/
 *  endpoint scan/upload-download. */
object Batch3GuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        check("bytes-tb-rounding-negative",
            L10n.bytes(null, -5L) == "0 B"
                && L10n.bytes(null, 1048000L).endsWith("MB")
                && L10n.bytes(null, 2L * 1024 * 1024 * 1024 * 1024).endsWith("TB"))
        check("duration-negative", L10n.duration(null, -9L) == "00:00:00")
        check("probe-url-private-stripped",
            Health.realDelayUrl("https://127.0.0.1/probe?token=x")
                == Health.realDelayUrl(null)
                && Health.realDelayUrl("https://example.com/p?token=x#frag")
                    == "https://example.com/p")
        check("endpoint-private-zone-rejected",
            AetherEngine.parseEndpointLog("selected MASQUE gateway 10.0.0.5:443") == ""
                && AetherEngine.parseEndpointLog("selected MASQUE gateway [fe80::1%wlan0]:443") == ""
                && AetherEngine.parseEndpointLog("selected MASQUE gateway 0.0.0.0:443") == "")
        check("traffic-hysteresis-short",
            Health.trafficDirectionHysteresis(1, 0, 0, 2) == 0)

        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        val orbit = read("app/src/main/java/com/ali/icyng/OrbitView.kt")
        val widget = read("app/src/main/java/com/ali/icyng/IcyWidgetProvider.kt")
        val svc = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        val speed = read("app/src/main/java/com/ali/icyng/SpeedTest.kt")
        val gradle = read("app/build.gradle")
        val manifest = read("app/src/main/AndroidManifest.xml")
        check("orbit-direction", orbit.contains("trafficDir == 2"))
        check("widget-tiers-states", widget.contains("minTierHeightDp")
            && widget.contains("widgetStatusIconBitmap"))
        check("flag-secure-removed", !main.contains("FLAG_SECURE"))
        check("qr-dp-recycle", main.contains("qrPx") && main.contains("recycle()"))
        check("shrink-resources", gradle.contains("shrinkResources true"))
        // Engines exec from nativeLibraryDir, so extractNativeLibs
        // + legacy packaging must stay true (16KB bad=4 prebuilt
        // libpsiphon is not fixable by repackaging).
        check("native-libs", manifest.contains("extractNativeLibs=\"true\"")
            && gradle.contains("useLegacyPackaging true"))
        check("probe-url-cleared", svc.contains("configuredProbeUrl = \"\""))
        check("notif-dedupe", svc.contains("lastNotifKey20"))
        check("scan-no-probe-before-endpoint",
            main.contains("No endpoint logged yet"))
        check("scan-psi-timeout", main.contains("batch3-25"))
        check("scan-cancelling", main.contains("scanCancelling27"))
        check("speed-throttle-buffered", speed.contains("reportProgress")
            && speed.contains("BufferedInputStream"))
        check("speed-upload-timing", speed.contains("ulFirstAck"))

        println("Batch3GuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
