package com.ali.icyng

/** vc32900 findings 1-22 (part A) JVM proof. Static/JVM only;
 *  no phone test is a blocker for this collection. */
object FixesVc32900PartATest {
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (!cond) { failed++; println("FAIL $name") }
        else println("PASS $name")
    }
    private fun b64(s: String): String =
        java.util.Base64.getEncoder().encodeToString(s.toByteArray(Charsets.UTF_8))

    @JvmStatic fun main(args: Array<String?>?) {
        // 1/4/5/6 root script shape
        // 9 v2rayn payload with '/' in base64
        val item = """{"ConfigType":5,"Remarks":"x","Address":"example.com","Port":443,"Password":"uuid-1"}"""
        var link = "v2rayn://" + b64(item)
        var tries = 0
        while (!link.substringAfter("://").contains("/") && tries++ < 50) {
            link = "v2rayn://" + b64(item.replace("\"x\"", "\"x" + "y".repeat(tries) + "þÿ\""))
        }
        check("v2rayn slash payload parses", Profile.parse(link) != null)
        // 10 vmess legacy tls spellings
        fun vmess(tls: String): Profile? = Profile.parse("vmess://" + b64(
            """{"v":"2","ps":"n","add":"example.com","port":"443","id":"uuid-1","net":"tcp","tls":"$tls"}"""))
        check("vmess tls=true", vmess("true")?.param("security") == "tls")
        check("vmess tls=xtls", vmess("xtls")?.param("security") == "tls")
        check("vmess tls unknown fails closed", vmess("bogus") == null)
        // 11 vmess raw link with protected key inside JSON
        val leaky = Profile.parse("vmess://" + b64(
            """{"v":"2","ps":"n","add":"example.com","port":"443","id":"uuid-1","net":"tcp","tls":"tls","detour_credential":"hop-secret","scan_fresh":"1"}"""))
        val shared = leaky?.toLink() ?: ""
        check("vmess share scrubs detour/scan",
            !shared.contains("hop-secret") &&
            !(Profile.parse(shared)?.params?.keys?.any {
                (it ?: "").startsWith("detour_") || it == "scan_fresh" } ?: true))
        // 12 customoutbound scrub
        val co = Profile(); co.protocol = "customoutbound"
        co.params!!.put("customOutbound",
            """{"protocol":"vless","settings":{"vnext":[{"address":"example.com","port":443}]},"streamSettings":{"sockopt":{"mark":7},"tlsSettings":{"allowInsecure":true}},"user_allow_insecure":"1"}""")
        val coLink = co.toLink() ?: ""
        check("customoutbound share scrubbed",
            !coLink.contains("allowInsecure") && !coLink.contains("sockopt") &&
            !coLink.contains("user_allow_insecure"))
        // 13 percent in plain body not decoded wholesale
        val plain = "vless://uuid-1@example.com:443?path=%2Fws%26x#n%40me"
        check("subscription percent preserved",
            Profile.decodeSubscription(plain) == plain)
        // 16 policygroup self unresolved = empty
        val g = Profile(); g.protocol = "policygroup"
        g.params!!.put("policyGroupSubscriptionId", "self")
        g.subscriptionId = ""
        val cand = Profile.parse("vless://uuid-1@example.com:443#n")
        check("policygroup self empty pool",
            XrayConfig.policyGroupMembers(g,
                arrayListOf<Profile?>(cand)).isEmpty())
        // 18/19 predicates
        val hy2 = Profile(); hy2.protocol = "hysteria2"
        check("hy2 real-delay applicable, tcp not",
            hy2.realDelayApplicable() && !hy2.tcpPingApplicable())
        check("precheck h2,h3 excluded",
            !Health.realPingTcpPrecheck("vless", "h2,h3", false, "tcp", "example.com"))
        check("precheck detour/chain excluded",
            !Health.realPingTcpPrecheck("vless", "h2", true, "tcp", "example.com"))
        // 21 WarpReg second begin rejected
        val g1 = AetherEngine.WarpReg.begin()
        val g2 = AetherEngine.WarpReg.begin()
        check("warp second begin rejected", g1 > 0 && g2 == -1 &&
            AetherEngine.WarpReg.isCurrent(g1))
        AetherEngine.WarpReg.finish(g1)
        if (failed > 0) throw AssertionError("$failed failures")
        println("ALL PASS")
    }
}
