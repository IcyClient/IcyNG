package com.ali.icyng

open class V290Test {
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
        internal @JvmStatic fun guardRejects(json: String?): Boolean {
            try {
                XrayConfig.rejectCatchAllDirect(MiniJson.parseObject(json))
                return false
            } catch (e: Exception) {
                return true
            }
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // plain freedom tagged local + catch-all must reject (no real frag)
            check("guard-local-tag-alone", guardRejects(("{\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"local\"}]," + "\"routing\":{\"rules\":[{\"type\":\"field\",\"port\":\"0-65535\",\"outboundTag\":\"local\"}]}}")))
            // real frag companion local stays allowed
            check("guard-local-with-frag", !(guardRejects(((("{\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"frag\",\"streamSettings\":{\"finalMask\":{\"tcp\":[{\"type\":\"fragment\"}]}}}," + "{\"protocol\":\"freedom\",\"tag\":\"local\"}],") + "\"routing\":{\"rules\":[{\"type\":\"field\",\"port\":\"0-65535\",\"outboundTag\":\"frag\"},") + "{\"type\":\"field\",\"inboundTag\":[\"dns-in\"],\"outboundTag\":\"local\"}]}}"))))
            // SIP008 plugin_opts without mode keeps tls/host/path
            var typed290: String? = "{\"servers\":[{\"server\":\"example.com\",\"server_port\":443,\"method\":\"aes-256-gcm\",\"password\":\"secretpw\",\"plugin\":\"v2ray-plugin\",\"plugin_opts\":\"tls;host=example.com;path=/ws\",\"remarks\":\"z\"}]}"
            var p: Profile? = (Profile.parseImport(typed290))!!.get(0)
            check("zeus-sip008-no-mode-tls", ("ws".equals((p)!!.param("type")) && "tls".equals((p)!!.param("security")) && "/ws".equals((p)!!.param("path"))))
            // host containing tls substring must not enable TLS
            var p2: Profile? = Profile()
            (p2)!!.protocol = "shadowsocks"
            ((p2)!!.params)!!.put("plugin", "v2ray-plugin")
            ((p2)!!.params)!!.put("plugin-opts", "mode=websocket;host=notls.example;path=/tls")
            Profile.normalizeSsPlugin(p2)
            check("zeus-no-tls-substring", "none".equals((p2)!!.`param`("security")))
            // quic mode must not become ws
            var p3: Profile? = Profile()
            (p3)!!.protocol = "shadowsocks"
            ((p3)!!.params)!!.put("plugin", "v2ray-plugin")
            ((p3)!!.params)!!.put("plugin-opts", "mode=quic;host=example.com")
            check("zeus-quic-not-ws", !(Profile.ssPluginWs(p3)))
            var p4: Profile? = Profile()
            (p4)!!.protocol = "shadowsocks"
            ((p4)!!.params)!!.put("plugin", "v2ray-plugin-x")
            check("zeus-plugin-name-strict", !(Profile.ssPluginWs(p4)))
            check("guard-companions-with-frag", !(guardRejects(((("{\"outbounds\":[{\"protocol\":\"direct\",\"tag\":\"tcp-frag\",\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"fragment\"}]}}}," + "{\"protocol\":\"direct\",\"tag\":\"tcp-direct\",\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"merge\"}]}}},") + "{\"protocol\":\"direct\",\"tag\":\"udp-direct\"}],") + "\"routing\":{\"rules\":[{\"network\":\"tcp\",\"outboundTag\":\"tcp-direct\"},{\"network\":\"udp\",\"outboundTag\":\"udp-direct\"}]}}"))))
            check("guard-companions-no-frag", guardRejects(("{\"outbounds\":[{\"protocol\":\"direct\",\"tag\":\"tcp-direct\"}]," + "\"routing\":{\"rules\":[{\"network\":\"tcp\",\"outboundTag\":\"tcp-direct\"}]}}")))
            var gl: String? = "[+] gool remembers 1.2.3.4:443 (outer) and 5.6.7.8:2408 (inner)"
            check("gool-hop-parse", ("1.2.3.4:443".equals(AetherEngine.parseHopEndpointLog(gl, false)) && "5.6.7.8:2408".equals(AetherEngine.parseHopEndpointLog(gl, true))))
            var gradle: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/build.gradle")))!!, charset("UTF-8"))
            check("version-29000", ((gradle)!!.contains("versionCode 33000") && (gradle)!!.contains("versionName '3.04'")))
            (System.out)!!.println((((("V290 " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
