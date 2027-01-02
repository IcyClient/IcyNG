package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Reference-project audit vs v2.94 qa-fixed. */
object V294RefTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(path: String): String =
        String(Files.readAllBytes(Paths.get(path)), Charsets.UTF_8)

    @JvmStatic fun main(args: Array<String>) {
        val gool = "[+] gool ready: masque 162.159.192.1:443 carries wireguard 188.114.96.1:2408 (GB)"
        check("ref-gool-ready-outer",
            AetherEngine.parseHopEndpointLog(gool, false) == "162.159.192.1:443")
        check("ref-gool-ready-inner",
            AetherEngine.parseHopEndpointLog(gool, true) == "188.114.96.1:2408")
        val gool6 = "[+] gool ready: masque [2606:4700:d0::a29f:c001]:443 carries wireguard [2606:4700:d1::ac43:6b01]:2408"
        check("ref-gool-ready-v6",
            AetherEngine.parseHopEndpointLog(gool6, false) == "[2606:4700:d0::a29f:c001]:443"
                && AetherEngine.parseHopEndpointLog(gool6, true) == "[2606:4700:d1::ac43:6b01]:2408")
        check("ref-gool-failed-inner-rejected",
            AetherEngine.parseHopEndpointLog(
                "[-] inner wireguard 188.114.96.9:2408 attempt failed", true)!!.isEmpty())
        for (proto in listOf("mim", "wiw", "gool-classic", "masque", "gool")) {
            val p = Profile()
            p.protocol = "aether"
            p.params!!.put("protocol", proto)
            p.params!!.put("scan", "turbo")
            p.manualScan = true
            val a = AetherEngine.buildArgs(p, "/tmp", "/tmp")!!
            val i = a.indexOf("--scan")
            check("ref-scan-mode-$proto", i >= 0 && a[i + 1] == "turbo")
        }
        check("ref-sni-move",
            AetherEngine.parseMasqueSniMove(
                "the scan reached gateways only with the server name Chess.com; switching to it") == "chess.com"
                && AetherEngine.parseMasqueSniMove("unrelated line")!!.isEmpty()
                && read("app/src/main/java/com/ali/icyng/MainActivity.kt")
                    .contains("parseMasqueSniMove"))

        fun vlessEch(ech: String?): Profile {
            val p = Profile()
            p.protocol = "vless"; p.address = "example.com"; p.port = 443
            p.credential = "11111111-1111-4111-8111-111111111111"
            p.params!!.put("security", "tls"); p.params!!.put("sni", "example.com")
            if (ech != null) p.params!!.put("ech", ech)
            return p
        }
        val dnsO = XrayConfig.Options()
        dnsO.iranBypass = true; dnsO.directDns = "9.9.9.9"
        val cfg = XrayConfig.build(vlessEch(null), dnsO)!!
        check("ref-xray-direct-dns-scoped",
            cfg.contains("\"tag\":\"direct-dns\"") && cfg.contains("9.9.9.9")
                && cfg.contains("geosite:category-ir"))
        check("ref-xray-ech-auto-cleared",
            !XrayConfig.build(vlessEch("auto"), XrayConfig.Options())!!
                .contains("echConfigList"))
        var echRejected = false
        try {
            val bad = vlessEch("-not-base64!!")
            echRejected = bad.connectability() != "ready" ||
                !XrayConfig.build(bad, XrayConfig.Options())!!
                    .contains("-not-base64")
        } catch (e: Exception) { echRejected = true }
        check("ref-xray-ech-bad-rejected", echRejected)

        val mitm = """[{"remarks":"MITM-fragA",
        "inbounds":[
        {"tag":"mixed-in","listen":"127.0.0.1","port":10808,"protocol":"mixed","settings":{"udp":true}},
        {"tag":"tls-decrypt-h11","listen":"127.0.0.1","port":11666,"protocol":"tunnel","settings":{"rewritePort":443,"followRedirect":true},"streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"usage":"issue","certificateFile":"mycert.crt","keyFile":"mycert.key"}]}}},
        {"tag":"tls-decrypt-h211","listen":"127.0.0.1","port":11777,"protocol":"tunnel","settings":{"rewritePort":443,"followRedirect":true},"streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"usage":"issue","certificateFile":"mycert.crt","keyFile":"mycert.key"}]}}}],
        "outbounds":[{"tag":"block","protocol":"block"},
        {"tag":"redirect-out-h11","protocol":"direct","settings":{"redirect":"127.0.0.1:11666"}},
        {"tag":"redirect-out-h211","protocol":"direct","settings":{"redirect":"127.0.0.1:11777"}},
        {"tag":"tcp-fragment-tls","protocol":"direct","streamSettings":{"finalmask":{"tcp":[{"type":"fragment"}]}}}],
        "routing":{"rules":[
        {"outboundTag":"block","network":"udp","ip":["0.0.0.0/0","::/0"]},
        {"outboundTag":"redirect-out-h11","network":"tcp","port":"443"},
        {"outboundTag":"block","port":"0-65535"}]}}]"""
        var mitmCfg = ""
        try {
            val ps = Profile.parseImport(mitm)
            val o = XrayConfig.Options()
            o.loopbackUser = "icyng"; o.loopbackPass = "testpass123456"
            o.iranBypass = true; o.dnsInsideTunnel = true
            mitmCfg = XrayConfig.build(ps!![0], o)!!
        } catch (e: Exception) { println("mitm error: ${e.message}") }
        check("ref-mitm-tunnel-redirect-builds", mitmCfg.contains("redirect-out-h11"))
        check("ref-mitm-cert-kept", mitmCfg.contains("mycert.crt") && mitmCfg.contains("mycert.key"))
        val iRedir = mitmCfg.indexOf("redirect-out-h11\",\"network\"")
        val iCatch = mitmCfg.lastIndexOf("tcp-fragment-tls")
        check("ref-catchall-after-reference-rules", iRedir >= 0 && iCatch > iRedir)
        for ((name, redir) in listOf("lan" to "192.168.1.1:11666", "orphan" to "127.0.0.1:19999")) {
            var rej = false
            try {
                XrayConfig.rejectPrivateCustomOutbounds(MiniJson.parseObject(
                    """{"inbounds":[{"tag":"t","listen":"127.0.0.1","port":11666,"protocol":"tunnel"}],
                    "outbounds":[{"tag":"d","protocol":"direct","settings":{"redirect":"$redir"}}]}"""))
            } catch (e: Exception) { rej = e.message!!.contains("direct redirect") }
            check("ref-redirect-$name-rejected", rej)
        }
        var rej2 = false
        try {
            XrayConfig.rejectPrivateCustomOutbounds(MiniJson.parseObject(
                """{"outbounds":[{"tag":"t","protocol":"direct","settings":{"redirect":"8.8.8.8:53"},
                "streamSettings":{"finalmask":{"tcp":[{"type":"fragment"}]}}}]}"""))
        } catch (e: Exception) { rej2 = e.message!!.contains("direct redirect") }
        check("ref-redirect-public-ip-port-rejected", rej2)

        fun prof(proto: String): Profile {
            val p = Profile(); p.protocol = proto
            p.address = "example.com"; p.port = 443
            p.credential = "11111111-1111-4111-8111-111111111111"
            return p
        }
        val kcp = prof("vmess")
        kcp.params!!.put("type", "kcp"); kcp.params!!.put("seed", "seed123")
        kcp.params!!.put("headerType", "srtp"); kcp.params!!.put("mtu", "10")
        kcp.params!!.put("tti", "5")
        val kcfg = XrayConfig.build(kcp, XrayConfig.Options())!!
        check("ref-kcp-mkcp-legacy", kcfg.contains("mkcp-legacy") && kcfg.contains("seed123")
            && kcfg.contains("\"header\":\"srtp\"") && !kcfg.contains("\"seed\":"))
        check("ref-kcp-mtu-tti-clamped", kcfg.contains("\"mtu\":21") && kcfg.contains("\"tti\":10"))
        for ((type, ok) in listOf("tcp" to true, "xhttp" to true, "grpc" to true,
                "ws" to false, "httpupgrade" to false, "kcp" to false)) {
            val rp = prof("vless")
            rp.params!!.put("type", type); rp.params!!.put("security", "reality")
            rp.params!!.put("pbk", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            check("ref-reality-$type", (rp.connectability() == "ready") == ok)
        }
        val fm = prof("vless")
        fm.params!!.put("type", "tcp"); fm.params!!.put("security", "tls")
        fm.params!!.put("sni", "example.com")
        fm.params!!.put("fm", """{"tcp":[{"type":"fragment","settings":{"packets":"tlshello"}}]}""")
        check("ref-fm-alias", XrayConfig.build(fm, XrayConfig.Options())!!.contains("tlshello"))
        val grpc = prof("vless")
        grpc.params!!.put("type", "grpc"); grpc.params!!.put("security", "tls")
        grpc.params!!.put("sni", "example.com"); grpc.params!!.put("serviceName", "svc")
        grpc.params!!.put("mode", "multi")
        check("ref-grpc-multi", XrayConfig.build(grpc, XrayConfig.Options())!!.contains("\"multiMode\":true"))
        val xh = prof("vless")
        xh.params!!.put("type", "xhttp"); xh.params!!.put("security", "tls")
        xh.params!!.put("sni", "example.com")
        xh.params!!.put("extra", """{"sessionIDPlacement":"header","sessionIDKey":"x-sid","scMaxBufferedPosts":30}""")
        val xcfg = XrayConfig.build(xh, XrayConfig.Options())!!
        check("ref-xhttp-sessionid", xcfg.contains("sessionIDPlacement") && xcfg.contains("x-sid"))
        val xh2 = prof("vless")
        xh2.params!!.put("type", "xhttp"); xh2.params!!.put("security", "tls")
        xh2.params!!.put("sni", "example.com")
        xh2.params!!.put("extra", """{"scMaxBufferedPosts":"10-20"}""")
        var xrej = false
        try { XrayConfig.build(xh2, XrayConfig.Options()) }
        catch (e: Exception) { xrej = true }
        check("ref-xhttp-buffered-range-rejected", xrej)
        val td = Profile.parse("vless://11111111-1111-4111-8111-111111111111@example.com.:443?type=tcp&security=tls&sni=example.com#td")
        check("ref-trailing-dot", td != null && td.address == "example.com")
        val badVmessJson = """{"v":"2","ps":"bad","add":"bad host!","port":"443","id":"11111111-1111-4111-8111-111111111111","aid":"0","net":"tcp","type":"none","tls":""}"""
        val badVmess = "vmess://" + java.util.Base64.getEncoder()
            .encodeToString(badVmessJson.toByteArray(Charsets.UTF_8))
        check("ref-vmess-bad-host-rejected", Profile.parse(badVmess) == null)
        val muxp = prof("vless")
        muxp.params!!.put("type", "tcp"); muxp.params!!.put("security", "tls")
        muxp.params!!.put("sni", "example.com"); muxp.params!!.put("mux", "8")
        check("ref-probe-no-mux", !XrayConfig.buildProbe(muxp, XrayConfig.Options())!!.contains("multiplex")
            && XrayConfig.build(muxp, XrayConfig.Options())!!.contains("\"multiplex\":{\"maxInnerConns\":8"))

        println("V294REF $passed PASS $failed FAIL")
        if (failed > 0) System.exit(1)
    }
}
