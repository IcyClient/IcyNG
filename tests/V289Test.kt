package com.ali.icyng

open class V289Test {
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
        @JvmStatic fun main(a: Array<String?>?) {
            var clash: String? = "proxies:\n- name: zss\ntype: ss\nserver: example.com\nport: 443\ncipher: aes-256-gcm\npassword: secretpw\n"
            check("clash-yaml-not-imported", (Profile.parseImport(clash))!!.isEmpty())
            var typedSs: String? = "{\"servers\":[{\"server\":\"example.com\",\"server_port\":443,\"method\":\"aes-256-gcm\",\"password\":\"secretpw\",\"plugin\":\"v2ray-plugin\",\"plugin_opts\":\"mode=websocket;tls;host=example.com;path=/ws\",\"remarks\":\"z\"}]}"
            var ps: MutableList<Profile?>? = Profile.parseImport(typedSs)
            var p: Profile? = (if ((ps)!!.isEmpty()) null else (ps)!!.get(0))
            check("zeus-sip008-ss-ws-tls", ((p != null) && "ws".equals((p)!!.param("type")) && "tls".equals((p)!!.param("security")) && "/ws".equals((p)!!.param("path"))))
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.loopbackUser = "u"
            (o)!!.loopbackPass = "p123456789"
            var cfg: String? = (if ((p == null)) "" else XrayConfig.build(p, o))
            check("zeus-sip008-ss-outbound", ((cfg)!!.contains("\"wsSettings\"") && (cfg)!!.contains("\"tlsSettings\"") && (cfg)!!.contains("\"path\":\"/ws\"")))
            var typedNoTls: String? = (typedSs)!!.replace("mode=websocket;tls;", "mode=websocket;")
            var p2: Profile? = (Profile.parseImport(typedNoTls))!!.get(0)
            check("zeus-sip008-ss-no-tls", ("ws".equals((p2)!!.param("type")) && "none".equals((p2)!!.param("security"))))
            var sb: String? = (((("{\"outbounds\":[{\"type\":\"shadowsocks\",\"tag\":\"z\"," + "\"server\":\"example.com\",\"server_port\":443,") + "\"method\":\"aes-256-gcm\",\"password\":\"secretpw\",") + "\"plugin\":\"v2ray-plugin\",") + "\"plugin_opts\":\"tls;host=example.com;path=/ws\"}]}")
            var p3: Profile? = (if ((Profile.parseImport(sb))!!.isEmpty()) null else (Profile.parseImport(sb))!!.`get`(0))
            check("zeus-typed-ss-rejected", p3 == null)
            check("speed-content-length", (((SpeedTest.contentLength("HTTP/1.1 200 OK\r\nContent-Length: 10000000\r\n\r\n") == (10000000).toLong()) && (SpeedTest.contentLength("HTTP/1.1 200 OK\r\n\r\n") == (-(1)).toLong())) && (SpeedTest.contentLength("HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n") == (-(1)).toLong())))
            check("speed-truncated-rejected", (((!(SpeedTest.downloadComplete((100000).toLong(), (10000000).toLong(), false, false)) && SpeedTest.downloadComplete((10000000).toLong(), (10000000).toLong(), false, false)) && SpeedTest.downloadComplete((100000).toLong(), (10000000).toLong(), true, false)) && SpeedTest.downloadComplete((0).toLong(), (10000000).toLong(), false, true)))
            check("http-vpn-effective", (((!(XrayConfig.effectiveHttpProxyVpn(true, 28, false)) && !(XrayConfig.effectiveHttpProxyVpn(true, 29, true))) && XrayConfig.effectiveHttpProxyVpn(true, 29, false)) && !(XrayConfig.effectiveHttpProxyVpn(false, 35, false))))
            var hp: Int = AetherEngine.allocateSessionPort(java.util.HashSet<Int?>(java.util.Arrays.asList(10808, 10810, 10811)))
            check("http-vpn-random-port", (((hp >= 32768) && (hp <= 60999)) && (hp != 10809)))
            var svc: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/java/com/ali/icyng/IcyVpnService.kt")))!!, charset("UTF-8"))
            check("http-vpn-service-gate", (((svc)!!.contains("effectiveHttpProxyVpn") && (svc)!!.contains("allocateSessionPort")) && (svc)!!.contains("http-vpn disabled")))
            var gradle: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/build.gradle")))!!, charset("UTF-8"))
            check("version-28900", ((gradle)!!.contains("versionCode 33000") && (gradle)!!.contains("versionName '3.04'")))
            // Serverless three structures: local/direct-dns companions
            // + universal rules must build (phone v2.88 core-init guard).
            var mechs: Array<String?>? = arrayOf("{\"tag\":\"tcp-frag\",\"protocol\":\"direct\",\"settings\":{\"fragment\":{\"packets\":\"tlshello\",\"length\":\"10-20\"}}}", "{\"tag\":\"tcp-frag\",\"protocol\":\"direct\",\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"fragment\",\"settings\":{}}]}}}", "{\"tag\":\"tcp-oob\",\"protocol\":\"direct\",\"streamSettings\":{\"sockopt\":{\"dialmode\":\"oob.1\"}}}")
            var mechTags: Array<String?>? = arrayOf("tcp-frag", "tcp-frag", "tcp-oob")
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 3)) {
                var cfgS: String? = (((((((((((((("[{\"remarks\":\"Serverless-v68-" + i____loop1) + "\",") + "\"inbounds\":[{\"tag\":\"mixed-in\",\"protocol\":\"mixed\",\"port\":10808}],") + "\"outbounds\":[{\"tag\":\"block\",\"protocol\":\"block\"},") + (mechs)!![i____loop1]) + ",") + "{\"tag\":\"local\",\"protocol\":\"direct\"},") + "{\"tag\":\"direct-dns\",\"protocol\":\"direct\"}],") + "\"routing\":{\"rules\":[") + "{\"inboundTag\":[\"mixed-in\"],\"network\":\"tcp\",\"ip\":[\"0.0.0.0/0\",\"::/0\"],\"outboundTag\":\"") + (mechTags)!![i____loop1]) + "\"},") + "{\"inboundTag\":[\"local\",\"direct-dns\"],\"network\":\"tcp,udp\",\"ip\":[\"0.0.0.0/0\",\"::/0\"],\"outboundTag\":\"local\"},") + "{\"port\":\"53\",\"network\":\"udp\",\"outboundTag\":\"direct-dns\"}]}}]")
                var ok: Boolean = true
                try {
                    var sp: Profile? = (Profile.parseImport(cfgS))!!.`get`(0)
                    var so: XrayConfig.Options? = XrayConfig.Options()
                    (so)!!.socksPort = 10808
                    (so)!!.loopbackUser = "u"
                    (so)!!.loopbackPass = "p123456789"
                    XrayConfig.build(sp, so, true)
                } catch (e: Exception) {
                    ok = false
                    (System.out)!!.println(((("serverless" + i____loop1) + " err ") + e))
                }
                check(("serverless-structure-" + i____loop1), ok)
                i____loop1++
            }
            check("hop-inner", (AetherEngine.parseHopEndpointLog("[+] inner endpoint 1.2.3.4:443 tunneled", true))!!.equals("1.2.3.4:443"))
            check("hop-outer", (AetherEngine.parseHopEndpointLog("[*] establishing outer MASQUE tunnel to 5.6.7.8:443", false))!!.equals("5.6.7.8:443"))
            var hf: AetherEditor.Fields? = AetherEditor.Fields()
            (hf)!!.protocol = "mim"
            check("hop-pair", ((AetherEditor.applyScannedEndpoint(hf, "5.6.7.8:443\n1.2.3.4:443", (10).toLong(), "mim") && ((hf)!!.outerHop)!!.equals("5.6.7.8:443")) && ((hf)!!.innerHop)!!.isEmpty()))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
