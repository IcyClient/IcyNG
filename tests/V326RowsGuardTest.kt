package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: th floor corrected-diff rows 14/16/24/28/33/37/38/39/40/85
 *  reconciled onto vc32500 in vc32700. Pin the ported markers so a
 *  later merge cannot silently drop them again. Static only; phone
 *  proof remains 0/870. */
object V326RowsGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val sub = read("app/src/main/java/com/ali/icyng/Subscription.kt")
        val xray = read("app/src/main/java/com/ali/icyng/XrayConfig.kt")
        val profile = read("app/src/main/java/com/ali/icyng/Profile.kt")
        val svc = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        val gradle = read("app/build.gradle")
        check("vc32700", gradle.contains("versionCode 33000"))
        check("row14-backoff-floor-5m", sub.contains("300000L"))
        check("row16-geoip-full-ir", xray.contains("full:ir"))
        check("row24-auto-url", profile.contains("handshakePsiphon"))
        check("row28-ech-friendly",
            read("app/src/main/res/values/strings.xml")
                .contains("ae_err_ech"))
        check("row33-insecure-pin-required",
            profile.contains("insecure-pin-required"))
        check("row33-no-allowinsecure-emit",
            !xray.contains("\"allowInsecure\":true"))
        check("row37-detour-udp-over-tcp", profile.contains("udp-over-tcp"))
        check("row38-coremin-all",
            profile.contains("coreMinVersion gate for every protocol"))
        check("row39-catchall-udp", xray.contains("tcp,udp"))
        // R3-11 supersedes row 40: custom fakedns pool and
        // destOverride are kept, not stripped.
        check("row40-fakedns-kept",
            xray.contains("customDnsHasFakeDns"))
        check("row85-clear-after-stop",
            svc.contains("clearPsiphonAfterStop(gen)"))
        println("RESULT V326RowsGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
