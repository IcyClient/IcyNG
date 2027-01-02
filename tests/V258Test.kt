package com.ali.icyng

open class V258Test {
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
        internal @JvmStatic fun read(name: String?): String? {
            __loop1@ for (base in arrayOf(".", "source", (java.lang.String.valueOf(System.getProperty("user.home")) + "/workspace/projects/icyng/source"))) {
                var f: java.io.File? = java.io.File(((base + "/app/src/main/java/com/ali/icyng/") + name))
                if ((f)!!.exists()) {
                    return String((java.nio.file.Files.readAllBytes((f)!!.toPath()))!!, charset("UTF-8"))
                }
            }
            return ""
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Health/retry: default never auto-disconnects.
            check("retry-default-never-gives-up", (Health.decide(999, 3, true) == Health.Decision.RECONNECT_SAME))
            check("retry-explicit-off-bounded", (Health.decide(4, 3, false) == Health.Decision.GIVE_UP))
            check("retry-explicit-off-within-budget", (Health.decide(3, 3, false) == Health.Decision.RECONNECT_SAME))
            check("retry-off-zero-budget", (Health.decide(1, 0, false) == Health.Decision.GIVE_UP))
            check("backoff-capped", (Health.backoffMs(1000) == 30000L))
            check("backoff-negative", (Health.backoffMs(-(5)) == 0L))
            // Non-session toggles never restart healthy VPN.
            __loop2@ for (k in arrayOf("connectAfterBoot", "exitIpAuto", "autoSort", "autoReconnect", "updatePrerelease", "dynamicColor", "twoColumn", "notifSpeed")) {
                check(("nonsession-" + k), Health.nonSessionToggle(k))
            }
            __loop3@ for (k in arrayOf("ipv6", "killSwitch", "sniffing", "lanShare", "iranBypass", null)) {
                check(("session-" + k), !(Health.nonSessionToggle(k)))
            }
            // Exit country: any 2-letter preserved (IR not rejected).
            var f: AetherEditor.Fields? = AetherEditor.Fields()
            (f)!!.exitCountry = "IR"
            check("exit-country-ir-ok", !((AetherEditor.validate(f))!!.contains("exit-country")))
            (f)!!.exitCountry = "IRN"
            check("exit-country-3letter-rejected", (AetherEditor.validate(f))!!.contains("exit-country"))
            (f)!!.exitCountry = ""
            check("exit-country-empty-ok", !((AetherEditor.validate(f))!!.contains("exit-country")))
            // Source guards.
            var main: String? = read("MainActivity.kt")
            check("dialog-stack", (main)!!.contains("sheetStack"))
            check("scan-cancel-only-last-sheet", (main)!!.contains("(sheetStack)!!.isEmpty() && (AetherEngine.SCAN_ACTIVE)!!.`get`()"))
            check("toast-app-context", ((main)!!.contains("Toast.makeText(getApplicationContext(),") && !((main)!!.contains("Toast.makeText(this,"))))
            check("collapsed-no-rows", (main)!!.contains("if (isCollapsed) {\n                    break@__loop126"))
            check("widget-refresh-select", (main)!!.contains("(store)!!.setSelectedId((p)!!.id)\n            IcyWidgetProvider.refreshAll(this)"))
            check("aether-save-reconnect", (main)!!.contains("reconnectAfterSettings((saved)!!.id)"))
            check("manual-preserve-invisible", ((main)!!.contains("else (`init`)!!.mux") && (main)!!.contains("else (`init`)!!.dialMode")))
            check("no-dead-psiphon-switch", (main)!!.contains("(psiBundled)!!.setEnabled(false)"))
            var svc: String? = read("IcyVpnService.kt")
            check("backoff-sliced", (svc)!!.contains("Math.min(left, 100L)"))
            check("retry-rereads-settings", (svc)!!.contains("Settings changed during retry"))
            check("failures-capped", (svc)!!.contains("failures < 100000"))
            // No --scan arg on normal connect (owner v2.58).
            var ap: Profile? = Profile()
            (ap)!!.protocol = "aether"
            ((ap)!!.params)!!.put("protocol", "wg")
            ((ap)!!.params)!!.put("scan", "turbo")
            ((ap)!!.params)!!.put("peer", "192.0.2.1:2408")
            check("normal-connect-no-scan-arg", !((AetherEngine.buildArgs(ap, "/tmp", "/tmp"))!!.contains("--scan")))
            (ap)!!.manualScan = true
            check("manual-scan-arg-allowed", ((AetherEngine.buildArgs(ap, "/tmp", "/tmp"))!!.contains("--scan") && (AetherEngine.buildArgs(ap, "/tmp", "/tmp"))!!.contains("--no-quick-reconnect")))
            var pp: Profile? = Profile()
            (pp)!!.protocol = "aether"
            ((pp)!!.params)!!.put("protocol", "masque")
            ((pp)!!.params)!!.put("psiphon", "only")
            ((pp)!!.params)!!.put("scan", "turbo")
            check("psiphon-normal-no-scan-arg", !((AetherEngine.buildArgs(pp, "/tmp", "/tmp"))!!.contains("--scan")))
            (System.out)!!.println((((("V258Test " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
