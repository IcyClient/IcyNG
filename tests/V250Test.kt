package com.ali.icyng

open class V250Test {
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
        internal @JvmStatic fun rule(domain: String?, ip: String?): Routing.Rule? {
            var r: Routing.Rule? = Routing.Rule("t", Routing.ACTION_PROXY)
            if ((domain != null)) {
                ((r)!!.domains)!!.add(domain)
            }
            if ((ip != null)) {
                ((r)!!.ips)!!.add(ip)
            }
            return r
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Chain prebuild guard: engine chain never prebuilt with
            // the dead fixed port (audit v2.50 #1).
            var svc: String? = read("IcyVpnService.kt")
            check("chain-no-prebuild", (svc)!!.contains("!(XrayConfig.needsEngine((o)!!.chainProfile))"))
            // Engine session ownership: late stop cannot clear a
            // newer session (audit v2.50 #2).
            var ownerA: Any? = Any()
            var ownerB: Any? = Any()
            check("owns-self", AetherEngine.ownsSession(ownerA, ownerA))
            check("owns-other", !(AetherEngine.ownsSession(ownerB, ownerA)))
            check("owns-null", !(AetherEngine.ownsSession(null, ownerA)))
            check("engine-ports-session-only", ((AetherEngine.enginePorts(45678, 45679))!!.size == 2))
            check("engine-ports-orphan-legacy", (((AetherEngine.enginePorts(0, 0))!!.size == 2) && ((AetherEngine.enginePorts(0, 0))!![0] == 1819)))
            var eng: String? = read("AetherEngine.kt")
            check("stop-owner-guarded", (eng)!!.contains("ownsSession(sessionOwner, this)"))
            // Editor preview masks live session ports (v2.79).
            check("preview-session-ports", !((read("AetherEditor.kt"))!!.contains("AetherEngine.sessionSocksPort()")))
            // Cross-origin redirect strips credential headers.
            var h: MutableMap<String?, String?>? = java.util.LinkedHashMap<String?, String?>()
            (h)!!.put("User-Agent", "UA")
            (h)!!.put("Accept", "*/*")
            (h)!!.put("Authorization", "Bearer x")
            (h)!!.put("Cookie", "c=1")
            var same: MutableMap<String?, String?>? = Subscription.headersForHop(h, "https://panel.example/sub", "https://panel.example/sub2")
            check("hop-same-keeps-auth", "Bearer x".equals((same)!!.`get`("Authorization")))
            var cross: MutableMap<String?, String?>? = Subscription.headersForHop(h, "https://panel.example/sub", "https://other.example/sub")
            check("hop-cross-strips-auth", ((!((cross)!!.containsKey("Authorization")) && !((cross)!!.containsKey("Cookie"))) && "UA".equals((cross)!!.`get`("User-Agent"))))
            check("hop-cross-port-strips", !((Subscription.headersForHop(h, "https://panel.example/sub", "https://panel.example:8443/sub"))!!.containsKey("Authorization")))
            check("hop-same-default-port", (Subscription.headersForHop(h, "https://panel.example/sub", "https://panel.example:443/sub"))!!.containsKey("Authorization"))
            // Truncated subscription body is an error, not partial.
            var fetcher: String? = read("SubscriptionFetcher.kt") + read("Subscription.kt") // pure reader extracted v3.04
            check("truncated-throws", (fetcher)!!.contains("subscription body truncated"))
            check("health-cap-overflow-throws", (read("Health.kt"))!!.contains("(overflow)!![0] = true"))
            // Routing matcher syntax.
            check("route-regexp-bad", !((Routing.validate(rule("regexp:[", null)))!!.isEmpty()))
            check("route-regexp-ok", (Routing.validate(rule("regexp:^a.*b\$", null)))!!.isEmpty())
            check("route-geosite-empty", !((Routing.validate(rule("geosite:", null)))!!.isEmpty()))
            check("route-geosite-ok", (Routing.validate(rule("geosite:category-ir", null)))!!.isEmpty())
            check("route-domain-empty", !((Routing.validate(rule("domain:", null)))!!.isEmpty()))
            check("route-domain-ir", (Routing.validate(rule("domain:.ir", null)))!!.isEmpty())
            check("route-keyword-empty", !((Routing.validate(rule("keyword:", null)))!!.isEmpty()))
            check("route-geoip-path", !((Routing.validate(rule(null, "geoip:../etc")))!!.isEmpty()))
            check("route-geoip-ok", (Routing.validate(rule(null, "geoip:ir")))!!.isEmpty())
            check("route-unknown-prefix", !((Routing.validate(rule("bogus:example.com", null)))!!.isEmpty()))
            // DNS setting validation.
            check("dns-http-rejected", !(XrayConfig.isValidDnsSetting("http://evil.example/dns", "plain", false)))
            check("dns-https-empty-host", !(XrayConfig.isValidDnsSetting("https://", "plain", false)))
            check("dns-garbage-path", !(XrayConfig.isValidDnsSetting("foo/bar", "plain", false)))
            check("dns-bad-port", !(XrayConfig.isValidDnsSetting("1.1.1.1:99999", "plain", false)))
            check("dns-bad-ip", !(XrayConfig.isValidDnsSetting("udp://999.999.999.999", "plain", false)))
            check("dns-userinfo", !(XrayConfig.isValidDnsSetting("https://user:pass@dns.example/dns-query", "plain", false)))
            check("dns-fragment", !(XrayConfig.isValidDnsSetting("1.1.1.1#x", "plain", false)))
            check("dns-ip-ok", XrayConfig.isValidDnsSetting("1.1.1.1", "plain", false))
            check("dns-doh-ok", XrayConfig.isValidDnsSetting("https://dns.example/dns-query", "plain", false))
            check("dns-host-ok", XrayConfig.isValidDnsSetting("dns.example", "doh", false))
            check("dns-udp-port-ok", XrayConfig.isValidDnsSetting("udp://1.1.1.1:5353", "plain", false))
            // Dialog alive guard + backup insecure strip + widget
            // per-id isolation + stats refresh + cache age guard.
            var main: String? = read("MainActivity.kt")
            check("sheet-alive-guard", (main)!!.contains("if (!(alive())) {\n            return null"))
            check("backup-strip-insecure-http", (main)!!.contains("(sub)!!.allowInsecureHttp = false"))
            var widget: String? = read("IcyWidgetProvider.kt")
            check("widget-per-id-try", (widget)!!.contains("One stale id must not block"))
            check("widget-no-duplicate-refresh", (widget)!!.contains("ACTION_APPWIDGET_OPTIONS_CHANGED"))
            check("stats-failure-refresh", (svc)!!.contains("last nonzero speeds forever"))
            check("no-country-cache", !((svc)!!.contains("bestCountryAtMs")))
            (System.out)!!.println(((("V250Test passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
