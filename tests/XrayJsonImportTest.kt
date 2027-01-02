package com.ali.icyng

/** Retained from SingBoxTest (vc32700): Xray JSON import and
 *  balancer single-exit checks. All fixtures synthetic. */
object XrayJsonImportTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }

    @JvmStatic fun main(args: Array<String?>?) {
        // Fork-only protocols are not parsed as connectable profiles.
        check("mieru link not offered",
            Profile.parse("mieru://u:p@example.com:443") == null)
        check("juicity link not offered",
            Profile.parse("juicity://u:p@example.com:443") == null)

        // --- Xray JSON import, dangerous outbounds skipped
        val xrayJson = "{\"outbounds\":[" +
            "{\"protocol\":\"vless\",\"tag\":\"v1\",\"settings\":{\"vnext\":[{" +
            "\"address\":\"example.com\",\"port\":443,\"users\":[{" +
            "\"id\":\"11111111-2222-3333-4444-555555555555\",\"flow\":\"xtls-rprx-vision\"," +
            "\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"," +
            "\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"example.com\"," +
            "\"publicKey\":\"syntheticPublicKey\",\"shortId\":\"abcd\"}}}," +
            "{\"protocol\":\"freedom\",\"tag\":\"direct\"}," +
            "{\"protocol\":\"blackhole\",\"tag\":\"block\"}," +
            "{\"protocol\":\"trojan\",\"tag\":\"tr\",\"settings\":{\"servers\":[{" +
            "\"address\":\"example.net\",\"port\":8443,\"password\":\"synthetic-pass\"}]}," +
            "\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\"," +
            "\"tlsSettings\":{\"serverName\":\"example.net\"}," +
            "\"wsSettings\":{\"path\":\"/ws\",\"headers\":{\"Host\":\"example.net\"}}}}" +
            "]}"
        val xImported = Profile.parseImport(xrayJson)!!
        check("xray json import count", xImported.size == 2)
        val v1 = if (xImported.isEmpty()) null else xImported[0]
        check("xray vless reality import",
            v1 != null && v1.protocol == "vless" &&
                v1.param("security") == "reality" &&
                v1.param("pbk") == "syntheticPublicKey" &&
                v1.param("flow") == "xtls-rprx-vision")
        val tr = if (xImported.size > 1) xImported[1] else null
        check("xray trojan ws import",
            tr != null && tr.protocol == "trojan" &&
                tr.param("type") == "ws" && tr.param("path") == "/ws")
        // Garbage JSON imports nothing, never guesses.
        check("garbage json empty",
            Profile.parseImport("{not json")!!.isEmpty())
        check("empty outbounds empty",
            Profile.parseImport("{\"outbounds\":[]}")!!.isEmpty())

        val xrayStation = Profile.parse(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443#xray")
        val user = Profile.parse(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443" +
                "?security=tls&sni=example.com#user")
        // Policy-group single-exit modes: first/sticky never rotate.
        for (strategy in arrayOf("first", "sticky")) {
            val o = XrayConfig.Options()
            o.balancerStrategy = strategy
            o.pool = java.util.Arrays.asList(user, xrayStation)
            val cfg = XrayConfig.build(user, o)
            check("balancer $strategy single exit",
                cfg != null && !cfg.contains("\"balancers\"") &&
                    MiniJson.parseObject(cfg) != null)
        }
        println("RESULT passed=$passed failed=$failed")
        if (failed > 0) System.exit(1)
    }
}
