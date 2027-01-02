package com.ali.icyng

open class V285CTest {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(n: String?, c: Boolean) {
            if (c) {
                passed++
                (System.out)!!.println(("PASS " + n))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + n))
            }
        }
        internal @JvmStatic fun read(n: String?): String? {
            return String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`(("app/src/main/java/com/ali/icyng/" + n))))!!, charset("UTF-8"))
        }
        internal @JvmStatic fun segment(s: String?, from: String?, to: String?): String? {
            var a: Int = (s)!!.indexOf((from)!!)
            if ((a < 0)) {
                return ""
            }
            var b: Int = (if ((to == null)) -(1) else (s)!!.indexOf((to)!!, (a + (from)!!.length)))
            return (if ((b < 0)) (s)!!.substring(a) else (s)!!.substring(a, b))
        }
        @JvmStatic fun main(a: Array<String?>?) {
            var ma: String? = read("MainActivity.kt")
            var svc: String? = read("IcyVpnService.kt")
            // MTU: effective range is the only accepted/displayed range
            check("mtu-clamp-low", (Profile.clampTunMtu(576, false) == 1280))
            check("mtu-clamp-high", (Profile.clampTunMtu(9000, false) == 1500))
            check("mtu-clamp-inside", (Profile.clampTunMtu(1400, false) == 1400))
            var prompt: String? = segment(ma, "fun promptMtu()", "// ---------- rules")
            check("mtu-prompt-range", (((prompt)!!.contains("(mtu >= 1280) && (mtu <= 1500)") && !((prompt)!!.contains("mtu >= 576"))) && !((prompt)!!.contains("mtu <= 9000"))))
            check("mtu-prompt-parse-toast", ((prompt)!!.contains("catch (e: Exception)") && (prompt)!!.contains("R.string.manual_invalid")))
            check("mtu-button-effective", (ma)!!.contains("var effectiveMtu: Int = Profile.clampTunMtu(storedMtu, false)"))
            check("mtu-service-clamp-always", ((svc)!!.contains("Profile.clampTunMtu((o)!!.mtu, false)") && !((svc)!!.contains("clampTunMtu((o)!!.mtu, (o)!!.proxyOnly)"))))
            // Hev TUN real since vc32800: toggle + log/timeout rows
            check("hev-note-honest", ((ma)!!.contains("R.string.set_hev_tun") && (ma)!!.contains("hevTcpTimeoutSec")))
            // Play Protect fixable cause: no auto-launch installer on resume
            var resume: String? = segment(ma, "protected override fun onResume()", "protected override fun onPause()")
            check("pending-no-autolaunch", !((resume)!!.contains("launchPendingInstall("))) // notify-only
            check("pending-prompt-once", !(ma)!!.contains("pendingInstallPromptedFor")) // notify-only
            check("pending-expiry", !(ma)!!.contains("markPendingLaunched")) // notify-only
            check("pending-no-legacy-minus1-write", (!((ma)!!.contains("+ \"|-1\")")) && !((ma)!!.contains("\"|-1\""))))
            // Fresh defect: non-session settings must not reconnect live VPN
            check("nonsession-helper", (((ma)!!.contains("internal @JvmStatic fun nonSessionSetting(key: String?): Boolean") && (ma)!!.contains("\"autoTestAfterUpdate\".equals(key)")) && (ma)!!.contains("\"concurrentTests\".equals(key)")))
            var intSet: String? = segment(ma, "fun intSetting(labelRes: Int, key: String?, def: Int, min: Int, max: Int): Button?", "/** PattNG settings extension cards")
            check("nonsession-intsetting", (intSet)!!.contains("if (!(nonSessionSetting(key)))"))
            check("nonsession-toggle", (ma)!!.contains("if (!(nonSessionSetting(key))) {\n                    reconnectAfterSettings()"))
            check("health-list-gap-documented", (!(Health.nonSessionToggle("autoTestAfterUpdate")) && !(Health.nonSessionToggle("concurrentTests"))))
            // Serverless (custom) connect/probe path must not block traffic
            check("serverless-probe-bounded", (((svc)!!.contains("serverlessProbeInconclusive") && (svc)!!.contains("probeRounds >= 3")) && (svc)!!.contains("(p)!!.isCustomKind(\"serverless\") && !((o)!!.proxyOnly)")))
            check("serverless-socks10808", (svc)!!.contains("if ((p)!!.isCustomKind(\"serverless\")) {\n                (o)!!.socksPort = 10808"))
            check("exitip-retry", ((svc)!!.contains("while ((attempt____loop21 < maxAttempts))") && (svc)!!.contains("val maxAttempts: Int = (if ((expectedRegion)!!.isEmpty()) 3 else 6)")))
            (System.out)!!.println((((("V285C: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
