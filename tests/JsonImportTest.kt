package com.ali.icyng


/** Row 36 complete Xray/typed-outbound JSON import tests. Synthetic only. */
open class JsonImportTest {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(name: String?, cond: Boolean) {
            if (cond) {
                passed++
                (System.out)!!.println(("PASS " + name))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + name))
            }
        }
        internal @JvmStatic fun find(list: MutableList<Profile?>?, proto: String?): Profile? {
            __loop1@ for (p in (list)!!) {
                if ((proto)!!.equals((p)!!.protocol)) {
                    return p
                }
            }
            return null
        }
        @JvmStatic fun main(args: Array<String?>?) {
            // --- dangerous outbounds rejected and counted, never profiles ---
            var dangerous: String? = ((((((((((((("{\"outbounds\":[" + "{\"type\":\"direct\",\"tag\":\"direct\"},") + "{\"type\":\"block\",\"tag\":\"block\"},") + "{\"type\":\"dns\",\"tag\":\"dns\"},") + "{\"type\":\"selector\",\"tag\":\"sel\",\"outbounds\":[\"direct\"]},") + "{\"type\":\"urltest\",\"tag\":\"auto\",\"outbounds\":[\"direct\"]},") + "{\"protocol\":\"freedom\",\"tag\":\"f\"},") + "{\"protocol\":\"blackhole\",\"tag\":\"b\"},") + "{\"protocol\":\"loopback\",\"tag\":\"l\"},") + "{\"type\":\"mieru\",\"tag\":\"m\",\"server\":\"example.com\",\"server_port\":443},") + "{\"type\":\"juicity\",\"tag\":\"j\",\"server\":\"example.com\",\"server_port\":443},") + "{\"type\":\"hysteria\",\"tag\":\"hy1\",\"server\":\"example.com\",\"server_port\":443},") + "{\"type\":\"tuic\",\"tag\":\"broken\",\"server\":\"example.com\"}") + "]}")
            var rep: Profile.ImportReport? = Profile.parseJsonImportReport(dangerous)
            check("dangerous none imported", ((rep)!!.profiles)!!.isEmpty())
            check("dangerous counted", ((rep)!!.rejectedDangerous == 8))
            check("unsupported fork+removed counted", ((rep)!!.rejectedUnsupported == 4))
            check("invalid counted", ((rep)!!.rejectedInvalid == 0))
            // --- Xray flat settings shape (current core line) ---
            var flat: String? = (((((((((((((((("{\"outbounds\":[" + "{\"protocol\":\"vless\",\"tag\":\"fv\",\"settings\":{") + "\"address\":\"example.com\",\"port\":443,") + "\"id\":\"11111111-2222-3333-4444-555555555555\",") + "\"flow\":\"xtls-rprx-vision\",\"encryption\":\"none\"},") + "\"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\",") + "\"realitySettings\":{\"serverName\":\"example.com\",") + "\"publicKey\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"shortId\":\"abcd\",") + "\"spiderX\":\"/sp\",\"mldsa65Verify\":\"syntheticPqv\"}}},") + "{\"protocol\":\"shadowsocks\",\"tag\":\"fs\",\"settings\":{") + "\"address\":\"example.net\",\"port\":8388,") + "\"method\":\"2022-blake3-aes-128-gcm\",") + "\"password\":\"AAAAAAAAAAAAAAAAAAAAAA==\",\"uot\":true}},") + "{\"protocol\":\"socks\",\"tag\":\"fk\",\"settings\":{") + "\"address\":\"example.org\",\"port\":1080,") + "\"user\":\"synthetic-user\",\"pass\":\"synthetic-pass\"}}") + "]}")
            var flatImported: MutableList<Profile?>? = Profile.parseImport(flat)
            check("xray flat import count", ((flatImported)!!.size == 3))
            var fv: Profile? = find(flatImported, "vless")
            check("xray flat vless reality fields", (((((fv != null) && (fv)!!.isConnectable()) && "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".equals((fv)!!.`param`("pbk"))) && "/sp".equals((fv)!!.`param`("spx"))) && "syntheticPqv".equals((fv)!!.`param`("pqv"))))
            var fs: Profile? = find(flatImported, "shadowsocks")
            check("xray flat ss uot", ((fs != null) && "1".equals((fs)!!.`param`("udp-over-tcp"))))
            var fvBadPqvThrew = false
            try { XrayConfig.build(fv, XrayConfig.Options()) } catch (e: IllegalArgumentException) { fvBadPqvThrew = (e.message ?: "").contains("mldsa65Verify") }
            check("xray flat bad pqv explicit error", fvBadPqvThrew)
            ((fv)!!.params)!!.put("pqv", "A".repeat(2603))
            check("xray flat config builds", ((fv != null) && (MiniJson.parseObject(XrayConfig.build(fv, XrayConfig.Options())) != null)))
            // --- Xray hysteria v2 with salamander + port hopping + pin ---
            var hy2: String? = (((((((((("{\"outbounds\":[{" + "\"protocol\":\"hysteria\",\"tag\":\"hy\",\"settings\":{") + "\"version\":2,\"address\":\"example.com\",\"port\":443},") + "\"streamSettings\":{\"network\":\"hysteria\",\"security\":\"tls\",") + "\"hysteriaSettings\":{\"version\":2,\"auth\":\"synthetic-pass\"},") + "\"tlsSettings\":{\"serverName\":\"example.com\",") + "\"pinnedPeerCertSha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"},") + "\"finalmask\":{\"udp\":[{\"type\":\"salamander\",\"settings\":{") + "\"password\":\"synthetic-obfs\"}}],") + "\"quicParams\":{\"udpHop\":{\"ports\":\"20000-30000\",\"interval\":30},") + "\"brutalUp\":\"100 mbps\",\"brutalDown\":\"200 mbps\"}}}}]}")
            var hyImported: MutableList<Profile?>? = Profile.parseImport(hy2)
            var hy: Profile? = find(hyImported, "hysteria2")
            check("xray hysteria2 import", ((((((hy != null) && (hy)!!.isConnectable()) && "synthetic-pass".equals((hy)!!.credential)) && "salamander".equals((hy)!!.`param`("obfs"))) && "20000-30000".equals((hy)!!.`param`("mport"))) && "100".equals((hy)!!.`param`("upmbps"))))
            var hyCfg: String? = (if ((hy == null)) "" else XrayConfig.build(hy, XrayConfig.Options()))
            check("xray hysteria2 round-trip config", ((((hyCfg)!!.contains("\"protocol\":\"hysteria\"") && (hyCfg)!!.contains("salamander")) && (hyCfg)!!.contains("pinnedPeerCertSha256")) && (MiniJson.parseObject(hyCfg) != null)))
            // --- Xray wireguard full fields ---
            var wgKey: String? = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            var wg: String? = (((((((((((("{\"outbounds\":[{\"protocol\":\"wireguard\",\"tag\":\"wg\"," + "\"settings\":{\"secretKey\":\"") + wgKey) + "\",") + "\"address\":[\"172.16.0.2/32\",\"fd00::2/128\"],\"mtu\":1280,") + "\"reserved\":[1,2,3],\"peers\":[{\"publicKey\":\"") + wgKey) + "\",") + "\"preSharedKey\":\"") + wgKey) + "\",") + "\"endpoint\":\"example.com:2408\",\"keepAlive\":25,") + "\"allowedIPs\":[\"0.0.0.0/0\",\"::/0\"]}]}}]}")
            var wgp: Profile? = find(Profile.parseImport(wg), "wireguard")
            check("xray wireguard import", (((((wgp != null) && "172.16.0.2/32,fd00::2/128".equals((wgp)!!.`param`("address"))) && "1,2,3".equals((wgp)!!.`param`("reserved"))) && "1280".equals((wgp)!!.`param`("mtu"))) && !(((wgp)!!.`param`("presharedKey"))!!.isEmpty())))
            // --- typed wireguard endpoint shape ---
            var sbWg: String? = (((((((((((("{\"endpoints\":[{\"type\":\"wireguard\",\"tag\":\"wg-ep\"," + "\"mtu\":1280,\"address\":[\"172.16.0.2/32\"],") + "\"private_key\":\"") + wgKey) + "\",\"peers\":[{") + "\"address\":\"example.com\",\"port\":2408,") + "\"public_key\":\"") + wgKey) + "\",") + "\"pre_shared_key\":\"") + wgKey) + "\",") + "\"allowed_ips\":[\"0.0.0.0/0\"],\"reserved\":[4,5,6]}]}]}")
            var sbWgp: Profile? = find(Profile.parseImport(sbWg), "wireguard")
            check("typed wg endpoint rejected", sbWgp == null)
            // --- typed hysteria2 port hopping / rates ---
            var sbHy: String? = ((((("{\"outbounds\":[{\"type\":\"hysteria2\",\"tag\":\"h\"," + "\"server\":\"example.com\",\"server_port\":443,") + "\"server_ports\":[\"20000:30000\"],\"hop_interval\":\"30s\",") + "\"up_mbps\":100,\"down_mbps\":200,\"password\":\"synthetic-pass\",") + "\"obfs\":{\"type\":\"salamander\",\"password\":\"synthetic-obfs\"},") + "\"tls\":{\"enabled\":true,\"server_name\":\"example.com\"}}]}")
            var sbHyp: Profile? = find(Profile.parseImport(sbHy), "hysteria2")
            check("typed hy2 rejected", sbHyp == null)
            // --- detour chain folded, hop not listed twice ---
            var detour: String? = ((((((("{\"outbounds\":[" + "{\"type\":\"vless\",\"tag\":\"main\",\"server\":\"example.com\",") + "\"server_port\":443,\"uuid\":\"11111111-2222-3333-4444-555555555555\",") + "\"detour\":\"hop\",\"tls\":{\"enabled\":true,") + "\"server_name\":\"example.com\"}},") + "{\"type\":\"socks\",\"tag\":\"hop\",\"server\":\"example.net\",") + "\"server_port\":1080,\"username\":\"synthetic-user\",") + "\"password\":\"synthetic-pass\"}]}")
            var detourImported: MutableList<Profile?>? = Profile.parseImport(detour)
            check("typed detour rejected", ((detourImported)!!.isEmpty()))
            var main: Profile? = (if ((detourImported)!!.isEmpty()) null else (detourImported)!!.`get`(0))
            check("typed detour no main", main == null)
            var detourCfg: String? = (if ((main == null)) "" else XrayConfig.build(main, XrayConfig.Options()))
            check("typed detour no config", (detourCfg)!!.isEmpty())
            // --- Xray dialerProxy chain ---
            var dialer: String? = ((((((("{\"outbounds\":[" + "{\"protocol\":\"trojan\",\"tag\":\"main\",\"settings\":{") + "\"address\":\"example.com\",\"port\":443,") + "\"password\":\"synthetic-pass\"},\"streamSettings\":{") + "\"network\":\"tcp\",\"security\":\"tls\",") + "\"sockopt\":{\"dialerProxy\":\"hop\"}}},") + "{\"protocol\":\"socks\",\"tag\":\"hop\",\"settings\":{") + "\"address\":\"example.net\",\"port\":1080}}]}")
            var dialerImported: MutableList<Profile?>? = Profile.parseImport(dialer)
            check("dialerProxy folded", (((dialerImported)!!.size == 1) && (((dialerImported)!!.`get`(0))!!.detourProfile() != null)))
            // --- bare outbound object and array root ---
            check("bare typed outbound rejected", ((Profile.parseImport((("{\"type\":\"trojan\",\"tag\":\"a\",\"server\":\"example.com\"," + "\"server_port\":443,\"password\":\"synthetic-pass\",") + "\"tls\":{\"enabled\":true,\"server_name\":\"example.com\"}}")))!!.isEmpty()))
            check("array typed root rejected", ((Profile.parseImport(("[{\"type\":\"trojan\",\"tag\":\"a\",\"server\":\"example.com\"," + "\"server_port\":443,\"password\":\"synthetic-pass\"}]")))!!.isEmpty()))
            // --- removed typed naive rejected (vc32700) ---
            var naive: String? = "{\"outbounds\":[{\"type\":\"naive\",\"tag\":\"n\",\"server\":\"example.com\",\"server_port\":443,\"username\":\"synthetic-user\",\"password\":\"synthetic-pass\"}]}"
            check("naive typed import rejected", find(Profile.parseImport(naive), "naive") == null)
            // --- transport headers / http host list ---
            var ws: String? = ((((("{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"w\"," + "\"server\":\"example.com\",\"server_port\":443,") + "\"uuid\":\"11111111-2222-3333-4444-555555555555\",") + "\"transport\":{\"type\":\"ws\",\"path\":\"/ws\",") + "\"headers\":{\"Host\":\"cdn.example.com\"}},") + "\"tls\":{\"enabled\":true,\"server_name\":\"example.com\"}}]}")
            var wsP: Profile? = find(Profile.parseImport(ws), "vless")
            check("typed ws rejected", wsP == null)
            // Serverless/MITM full config -> custom profile, TUN added
            var serverless: String? = (((("[{\"remarks\":\"Serverless frag\"," + "\"inbounds\":[{\"tag\":\"socks-in\",\"protocol\":\"socks\",\"port\":10808}],") + "\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\",") + "\"streamSettings\":{\"sockopt\":{\"dialMode\":\"Decoy222.auto.chatgpt.com\"}}}],") + "\"routing\":{\"rules\":[]}}]")
            var custom: MutableList<Profile?>? = Profile.parseImport(serverless)
            check("serverless custom imported", ((((custom)!!.size == 1) && "custom".equals(((custom)!!.`get`(0))!!.protocol)) && ((custom)!!.`get`(0))!!.isConnectable()))
            if (!((custom)!!.isEmpty())) {
                var cfg: String? = XrayConfig.build((custom)!!.`get`(0), XrayConfig.Options())
                check("custom tun inbound added", (cfg)!!.contains("\"tun-in\""))
                check("custom outbound kept", (cfg)!!.contains("Decoy222.auto.chatgpt.com"))
                var cf: ManualProfile.Fields? = ManualProfile.fromProfile((custom)!!.`get`(0))
                (cf)!!.name = "Edited serverless"
                var ce: Profile? = ManualProfile.toEditedProfile(cf)
                check("custom edit round-trip", ((ce != null) && "Edited serverless".equals((ce)!!.name)))
            }
            (System.out)!!.println((((("JsonImportTest: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
