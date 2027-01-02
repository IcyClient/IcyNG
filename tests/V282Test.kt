package com.ali.icyng

import java.util.*

open class V282Test {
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
            // Widget: only config name, no ping/speed/server/exit/toggle
            var wp: String? = read("IcyWidgetProvider.kt")
            check("widget-no-ping-speed", ((((!((wp)!!.contains("widget_ping")) && !((wp)!!.contains("widget_speed"))) && !((wp)!!.contains("widget_server"))) && !((wp)!!.contains("widget_exit"))) && !((wp)!!.contains("widget_toggle"))))
            check("widget-icons", ((wp)!!.contains("widgetStatusIconBitmap") && !(wp)!!.contains("widget_button_on")))
            check("widget-conn-toggle", (wp)!!.contains("setOnClickPendingIntent(R.id.widget_conn_icon"))
            __loop1@ for (lay in arrayOf("widget_icyng.xml", "widget_icyng.xml")) {
                var l: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`(("app/src/main/res/layout/" + lay))))!!, charset("UTF-8"))
                check(("layout-" + lay), (((((l)!!.contains("ic_launcher") && (l)!!.contains("widget_status")) && (l)!!.contains("widget_conn_icon")) && !((l)!!.contains("widget_ping"))) && !((l)!!.contains("widget_speed"))))
                check(("layout-ltr-" + lay), (((l)!!.indexOf("ic_launcher") < (l)!!.indexOf("widget_status")) && ((l)!!.indexOf("widget_status") < (l)!!.indexOf("widget_conn_icon"))))
            }
            // ExitInfo country code separate from name
            var r: ExitInfo.Result? = ExitInfo.parse("{\"ip\":\"192.0.2.9\",\"country_name\":\"Sweden\",\"country_code\":\"SE\",\"city\":\"Stockholm\"}")
            check("exit-code", ("SE".equals((r)!!.countryCode) && "Sweden".equals((r)!!.country)))
            var r2: ExitInfo.Result? = ExitInfo.parse("ip=192.0.2.9\nloc=NL\n")
            check("exit-loc-code", "NL".equals((r2)!!.countryCode))
            var svc: String? = read("IcyVpnService.kt")
            check("region-code-compare", (svc)!!.contains("(info)!!.countryCode"))
            check("region-cleared", ((java.util.regex.Pattern.compile("expectedExitRegion = \"\"").split((svc)!!))!!.size >= 3))
            // Serverless dns-in not block; custom rules + quic; direct redirect banned
            var sl: String? = (("[ {\"remarks\":\"Serverless-test\",\"inbounds\":[{\"tag\":\"mixed-in\",\"protocol\":\"mixed\",\"port\":10808,\"settings\":{}}]," + "\"outbounds\":[{\"tag\":\"block\",\"protocol\":\"block\"},{\"tag\":\"tcp-frag\",\"protocol\":\"direct\",\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"fragment\",\"settings\":{}}]}}},{\"tag\":\"udp-direct\",\"protocol\":\"direct\",\"streamSettings\":{\"sockopt\":{}}}],") + "\"routing\":{\"rules\":[{\"network\":\"tcp\",\"ip\":[\"0.0.0.0/0\",\"::/0\"],\"outboundTag\":\"tcp-frag\"},{\"network\":\"udp\",\"ip\":[\"0.0.0.0/0\",\"::/0\"],\"outboundTag\":\"udp-direct\"},{\"port\":\"0-65535\",\"outboundTag\":\"block\"}]}}]")
            var slp: MutableList<Profile?>? = Profile.parseImport(sl)
            var so: XrayConfig.Options? = XrayConfig.Options()
            (so)!!.socksPort = 10808
            (so)!!.loopbackUser = "u"
            (so)!!.loopbackPass = "p123456789"
            (so)!!.blockQuic = true
            var cr: Routing.Rule? = Routing.Rule("mine", Routing.ACTION_BLOCK)
            ((cr)!!.domains)!!.add("domain:example.net")
            ((so)!!.customRules)!!.add(cr)
            var built: String? = XrayConfig.build((slp)!!.`get`(0), so, true)
            check("dns-in-not-block", (built)!!.contains("\"inboundTag\":[\"dns-in\"],\"outboundTag\":\"tcp-frag\""))
            check("custom-quic", (built)!!.contains("\"network\":\"udp\",\"port\":\"443\""))
            check("custom-rule", (built)!!.contains("domain:example.net"))
            var redir: String? = (sl)!!.replace("\"tag\":\"udp-direct\",\"protocol\":\"direct\",\"streamSettings\"", "\"tag\":\"udp-direct\",\"protocol\":\"direct\",\"settings\":{\"redirect\":\"127.0.0.1:2375\"},\"streamSettings\"")
            var rp: MutableList<Profile?>? = Profile.parseImport(redir)
            var rejected: Boolean = false
            try {
                XrayConfig.build((rp)!!.`get`(0), so, true)
            } catch (e: Exception) {
                rejected = (java.lang.String.valueOf((e)!!.message))!!.contains("redirect")
            }
            check("direct-redirect-rejected", rejected)
            // Clash YAML removed: groups/rules body not imported.
            var crs: Profile.ImportResult? = Profile.parseImportResult("proxies:\n- name: t1\ntype: trojan\nserver: example.com\nport: 443\npassword: pw123\nproxy-groups:\n- name: G\ntype: select\nproxies: [t1]\nrules:\n- MATCH,G\n")
            check("clash-yaml-truncated-not-imported", ((crs)!!.truncated && ((crs)!!.profiles)!!.isEmpty() && (crs)!!.invalid >= 1))
            // XHTTP distinct download unsupported, same download ready-ish
            var dl: String? = java.net.URLEncoder.encode("{\"downloadSettings\":{\"address\":\"dl.example.net\",\"port\":8443}}", java.nio.charset.StandardCharsets.UTF_8)
            var dp: Profile? = Profile.parse((("vless://33333333-3333-4333-8333-333333333333@example.com:443?type=xhttp&security=tls&extra=" + dl) + "#xh"))
            check("xhttp-download-unsupported", ((dp != null) && ((dp)!!.connectability())!!.equals("unsupported:xhttp-download")))
            // Oversize JSON array salvage + truncated
            var sb: StringBuilder? = StringBuilder("[")
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 60000)) {
            if ((i____loop2 > 0)) {
            (sb)!!.append(",")
            }
            (((sb)!!.append("\"vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls#n"))!!.append(i____loop2))!!.append("\"")
            i____loop2++
            }
            (sb)!!.append("]")
            var big: Profile.ImportResult? = Profile.parseImportResult((sb)!!.toString())
            check("oversize-json-salvage", !(((big)!!.profiles)!!.isEmpty()))
            check("oversize-json-truncated", (big)!!.truncated)
            // Xray DNS section (kept engine).
            var dnsP: Profile? = Profile.parse("vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&sni=example.com#dns")
            var dnsO: XrayConfig.Options? = XrayConfig.Options()
            (dnsO)!!.dnsServer = "https://8.8.8.8/dns-query"
            (dnsO)!!.preferIpv6 = true
            var sbc: String? = XrayConfig.build(dnsP, dnsO)
            check("xray-dns", ((sbc)!!.contains("\"dns\"") && (sbc)!!.contains("8.8.8.8")))
            check("xray-dns-prefer-ipv6", (sbc)!!.contains("UseIPv6"))
            check("ip-literal", (Routing.isIpLiteral("8.8.8.8") && !(Routing.isIpLiteral("dns.example.net")) && !(Routing.isIpLiteral("999.1.1.1"))))
            // Geo lock / pending persist / duplicate settings source checks
            check("geo-extract-lock", (svc)!!.contains("synchronized((GeoUpdate::class.java)!!)"))
            var ma: String? = read("MainActivity.kt")
            check("pending-cleanup-only", ((ma)!!.contains("pendingApkRecord") && (ma)!!.contains("clearPendingUpdate") && !((ma)!!.contains("savePendingUpdate"))))
            check("pending-reverify", !(ma)!!.contains("Updater.verifySha256(pending, sha)")) // notify-only
            check("settings-sniffing-once", ((java.util.regex.Pattern.compile("\"sniffing\"").split((ma)!!))!!.size == 2))
            check("settings-notifspeed-once", ((java.util.regex.Pattern.compile("\"notifSpeed\"").split((ma)!!))!!.size == 3)) // toggle + refresh-on-change (v3.04)
            check("warp-dedupe", (ma)!!.contains("triedRegArgs"))
            (System.out)!!.println((((("V282: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
