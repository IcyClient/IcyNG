package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** v2.94 fault hunt f7431e5a remainder. */
object V294Test {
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
        check("version-29400", gradle.contains("versionCode 33000")
            && gradle.contains("versionName '3.04'"))

        // Status: threshold + hysteresis, keepalive noise idle.
        check("status-noise-idle", Health.trafficDirection(500, 900) == 0)
        check("status-up", Health.trafficDirection(2048, 0) == 1)
        check("status-down", Health.trafficDirection(0, 2048) == 2)
        check("status-both", Health.trafficDirection(2048, 2048) == 3)
        check("status-hyst-holds", Health.trafficDirectionHysteresis(1, 0, 0, 1) == 1)
        check("status-hyst-expires", Health.trafficDirectionHysteresis(1, 0, 0, 3) == 0)
        check("tick-deadline", Health.nextTickDelayMs(1100, 1050) == 50L
            && Health.nextTickDelayMs(900, 1050) == 0L)
        val svc = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        check("status-raw-only-connected", svc.contains("trafficDirectionHysteresis")
            && svc.contains("if (statusCode == ST_CONNECTED) statusDirection else 0")
            && svc.contains("nextTickAtMs += 1000L"))
        check("probe-no-plus500-rotation", !svc.contains("perTry) + 500")
            && svc.contains("lastProbeUrlIndex + i____loop41"))
        check("probe-first-round-fast", Health.probeRoundTimeoutMs(0, false) == 1600)
        check("psiphon-settle-clear", svc.contains("mismatchStreak")
            && svc.contains("clearPsiphonData"))

        // Speed: sample floor + cancel-all + partial results.
        check("speed-sample-floor", !SpeedTest.sampleUsable(65536, 100)
            && SpeedTest.sampleUsable(262144, 250))
        val speed = read("app/src/main/java/com/ali/icyng/SpeedTest.kt")
        check("speed-cancel-all", speed.contains("activeSockets")
            && speed.contains("speedtest upload empty")
            && speed.contains("Partial result"))
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("speed-reset-generation", main.contains("speedGen")
            && main.contains("myActiveId"))
        check("ticker-connecting-100ms", main.contains("ST_CONNECTING) 100L else 1000L"))

        // Widget scale wider + MAX dims + no title.
        check("widget-scale-grows", Health.widgetConnIconDp(600, 400) > Health.widgetConnIconDp(280, 140)
            && Health.widgetStatusSp(600, 400) > Health.widgetStatusSp(280, 140))
        val widget = read("app/src/main/java/com/ali/icyng/IcyWidgetProvider.kt")
        check("widget-max-no-title", widget.contains("OPTION_APPWIDGET_MAX_WIDTH")
            && !widget.contains("widget_title")
            && !widget.contains("config name + connection"))

        // Psiphon/handshake/WARP register args.
        check("handshake-uppercase", AetherEngine.normalizeHandshakeVia("de") == "DE"
            && AetherEngine.normalizeHandshakeVia("https://x.example") == "https://x.example")
        check("masque-family", AetherEngine.isMasqueFamilyMode("masque")
            && AetherEngine.isMasqueFamilyMode("all")
            && !AetherEngine.isMasqueFamilyMode("wg"))
        val aether = read("app/src/main/java/com/ali/icyng/AetherEngine.kt")
        // Register flags the engine does not accept must not be
        // invented; current exit_loc does reach registerArgs.
        check("warp-register-editor-fields", aether.contains("exitCountry")
            && !aether.contains("addOpt(args, \"--dial-mode\""))

        // XHTTP extra nulls + string booleans.
        var extraOk = false
        try {
            val out = XrayConfig.validatedXhttpExtra(
                """{"headers":{"X-Test":"v","X-Null":null},"noGRPCHeader":"true","xPaddingBytes":null,"xmux":{"maxConcurrency":4,"maxConnections":null}}""")
            extraOk = out!!.contains("\"noGRPCHeader\":true")
                && !out.contains("xPaddingBytes") && !out.contains("X-Null")
                && out.contains("maxConcurrency")
        } catch (e: Exception) { println("xhttp extra error: ${e.message}") }
        check("xhttp-null-stringbool", extraOk)
        val profile = read("app/src/main/java/com/ali/icyng/Profile.kt")
        check("xhttp-extra-only-xhttp", profile.contains("\"xhttp\".equals(xt) || \"splithttp\".equals(xt))"))
        check("zeus-plugin-opts-kept", profile.contains("ss_skip_cert_verify")
            && profile.contains("ss_http_upgrade")
            && profile.contains("\"encryption\"")
            )
        val xray = read("app/src/main/java/com/ali/icyng/XrayConfig.kt")
        check("zeus-ws-headers-grpc-multi", xray.contains("ws_header_")
            && xray.contains("multiMode"))

        // Kotlin preserved, no Java in app/tests.
        var javaCount = 0
        Files.walk(Paths.get("app/src")).forEach { if (it.toString().endsWith(".java")) javaCount++ }
        Files.walk(Paths.get("tests")).forEach { if (it.toString().endsWith(".java")) javaCount++ }
        check("kotlin-zero-java", javaCount == 0)

        println("V294Test passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
