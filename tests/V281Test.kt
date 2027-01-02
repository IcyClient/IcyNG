package com.ali.icyng

import java.util.*

open class V281Test {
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
        @JvmStatic fun main(a: Array<String?>?) {
            // blockQuic before fakeDns + proxy-only direct scope: source order
            var xc: String? = read("XrayConfig.kt")
            check("quic-before-fakedns", ((xc)!!.indexOf("presetBlockQuic(), balancer))\n            }\n            if ((o)!!.fakeDns)") >= 0))
            check("direct-loopback-scope", (xc)!!.contains("\"socks-in\", \"http-in\""))
            // oversize import parses head
            var sb: StringBuilder? = StringBuilder()
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 60000)) {
                (((sb)!!.append("vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls#n"))!!.append(i____loop1))!!.append("\n")
                i____loop1++
            }
            var big: Profile.ImportResult? = Profile.parseImportResult((sb)!!.toString())
            check("oversize-not-empty", !(((big)!!.profiles)!!.isEmpty()))
            check("oversize-truncated", (big)!!.truncated)
            // clash rejected truncated + mixed links
            var clash: String? = "proxies:\n  - name: t1\n    type: trojan\n    server: example.com\n    port: 443\n    password: pw123\n  - name: bad\n    type: snell\n    server: example.com\n    port: 443\nvless://22222222-2222-4222-8222-222222222222@example.org:443?security=tls#link1\n"
            var cr: Profile.ImportResult? = Profile.parseImportResult(clash)
            check("clash-rejected-truncated", (cr)!!.truncated)
            check("clash-mixed-link-salvaged", (((cr)!!.profiles)!!.size == 1) && "vless".equals((((cr)!!.profiles)!!.get(0))!!.protocol))
            // filter before cap logic
            var sub: Subscription? = Subscription()
            (sub)!!.filterInclude = "keep"
            var many: MutableList<Profile?>? = ArrayList<Profile?>()
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 600)) {
                var p: Profile? = Profile()
                (p)!!.protocol = "vless"
                (p)!!.address = "example.com"
                (p)!!.port = 443
                (p)!!.name = (((if ((i____loop2 < 500)) "drop" else "keep")) + i____loop2)
                (p)!!.credential = "x"
                (p)!!.refreshId()
                (many)!!.add(p)
                i____loop2++
            }
            check("filter-before-cap", ((Subscription.capProfiles((sub)!!.filterFresh(many)))!!.size == 100))
            // helpers
            check("sheet-fits", (Health.sheetScrollHeight(360, 90) <= 270))
            check("sheet-normal", (Health.sheetScrollHeight(2000, 90) == 1640))
            check("widget-tier-short", (Health.widgetTier(250, 110) == 0))
            check("widget-tier-med", (Health.widgetTier(250, 140) == 1))
            check("probe-user-first", ((Health.probeTargets("https://example.com/ping"))!!.`get`(0))!!.equals("https://example.com/ping"))
            check("probe-defaults-kept", ((Health.probeTargets(""))!!.size >= 3))
            check("port-conflict", (Health.portConflict(1080, 1080, 8080) && !(Health.portConflict(1, 2, 3))))
            var ma: String? = read("MainActivity.kt")
            check("perapp-single-load", !((ma)!!.contains("store.loadPerApp().packages.contains")))
            check("rtl-padding", ((ma)!!.contains("setPaddingRelative(dp(34)") && !((ma)!!.contains("setPadding(dp(34)"))))
            // xhttp extra unknown stripped, mode lifted, valid kept
            var xhExtra: String? = java.net.URLEncoder.encode("{\"mode\":\"stream-up\",\"downloadSettings\":{\"address\":\"evil\"},\"futureKey\":123,\"xPaddingBytes\":\"10-20\"}", java.nio.charset.StandardCharsets.UTF_8)
            var xhp: Profile? = Profile.parse((("vless://33333333-3333-4333-8333-333333333333@example.com:443?type=xhttp&security=tls&extra=" + xhExtra) + "#xh"))
            check("xhttp-unknown-not-rejected", (xhp != null))
            check("xhttp-mode-lifted", ((xhp != null) && "stream-up".equals((xhp)!!.`param`("mode"))))
            check("xhttp-valid-kept", ((xhp != null) && ((xhp)!!.`param`("extra"))!!.contains("xPaddingBytes")))
            check("xhttp-unknown-stripped", (((xhp != null) && !(((xhp)!!.`param`("extra"))!!.contains("futureKey"))) && !(((xhp)!!.`param`("extra"))!!.contains("downloadSettings"))))
            check("xhttp-validated-strips", !((XrayConfig.validatedXhttpExtra("{\"futureKey\":1,\"xPaddingBytes\":\"1-2\"}"))!!.contains("futureKey")))
            // serverless v68: direct/block protocols + lowercase finalmask
            var sl: String? = (("[ {\"remarks\":\"Serverless-test\",\"inbounds\":[{\"tag\":\"mixed-in\",\"protocol\":\"mixed\",\"port\":10808,\"settings\":{}}]," + "\"outbounds\":[{\"tag\":\"block\",\"protocol\":\"block\"},{\"tag\":\"tcp-frag\",\"protocol\":\"direct\",\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"fragment\",\"settings\":{}}]}}},{\"tag\":\"udp-direct\",\"protocol\":\"direct\",\"streamSettings\":{\"sockopt\":{}}}],") + "\"routing\":{\"rules\":[{\"network\":\"tcp\",\"ip\":[\"0.0.0.0/0\",\"::/0\"],\"outboundTag\":\"tcp-frag\"},{\"network\":\"udp\",\"ip\":[\"0.0.0.0/0\",\"::/0\"],\"outboundTag\":\"udp-direct\"},{\"port\":\"0-65535\",\"outboundTag\":\"block\"}]}}]")
            var slp: MutableList<Profile?>? = Profile.parseImport(sl)
            check("serverless-v68-imported", (((slp)!!.size == 1) && ((slp)!!.`get`(0))!!.isCustomKind("serverless")))
            var slBuilt: String? = ""
            try {
                var so: XrayConfig.Options? = XrayConfig.Options()
                (so)!!.socksPort = 10808
                (so)!!.loopbackUser = "u"
                (so)!!.loopbackPass = "p123456789"
                slBuilt = XrayConfig.build((slp)!!.`get`(0), so, true)
            } catch (e: Exception) {
                slBuilt = ("ERR " + e)
            }
            check("serverless-v68-builds", ((slBuilt)!!.contains("tcp-frag") && !((slBuilt)!!.startsWith("ERR"))))
            check("serverless-no-dup-block", ((java.util.regex.Pattern.compile("\"tag\":\"block\"").split((slBuilt)!!, -(1)))!!.size == 2))
            check("region-match", ((Health.regionMatches("SE", "se") && !(Health.regionMatches("SE", "NL"))) && Health.regionMatches("", "NL")))
            check("warp-4-attempts", (ma)!!.contains("attempt____loop230 < 4"))
            var wp: String? = read("IcyWidgetProvider.kt")
            check("widget-green-red", ((wp)!!.contains("0xFF22C55E") && (wp)!!.contains("0xFFEF4444") && !(wp)!!.contains("widget_button_on")))
            check("widget-no-glyph", !((wp)!!.contains("\\u23FB")))
            (System.out)!!.println((((("V281: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
