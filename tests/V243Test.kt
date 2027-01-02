package com.ali.icyng

import java.util.*

open class V243Test {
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
        internal @JvmStatic fun rule(vararg kv: Any?): MutableMap<String?, Any?>? {
            var r: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (r)!!.put("type", "field")
            var i____loop1: Int = 0
            __loop1@ while (((i____loop1 + 1) < (kv)!!.size)) {
                (r)!!.put((((kv)!![i____loop1]) as String?), (kv)!![(i____loop1 + 1)])
                i____loop1 = (i____loop1 + 2)
            }
            return r
        }
        internal @JvmStatic fun customRejected(rules: MutableList<Any?>?, tunV4: String?): Boolean {
            var cfg: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            var obs: MutableList<Any?>? = ArrayList<Any?>()
            var proxy: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (proxy)!!.put("protocol", "vless")
            (proxy)!!.put("tag", "proxy")
            (obs)!!.add(proxy)
            var direct: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (direct)!!.put("protocol", "freedom")
            (direct)!!.put("tag", "direct")
            (obs)!!.add(direct)
            (cfg)!!.put("outbounds", obs)
            var routing: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (routing)!!.put("rules", rules)
            (cfg)!!.put("routing", routing)
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.tunAddrV4 = tunV4
            try {
                XrayConfig.rejectCatchAllDirect(cfg, o)
                return false
            } catch (e: IllegalArgumentException) {
                return true
            }
        }
        internal @JvmStatic fun rules(vararg rs: MutableMap<String?, Any?>?): MutableList<Any?>? {
            return ArrayList<Any?>(java.util.Arrays.asList(*(rs)!!))
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Custom TUN address wiring (v2.43): source guard judges
            // against the user-changed vpnIfaceAddr, not only default.
            check("custom-tun-source-single", customRejected(rules(rule("source", java.util.Arrays.asList("10.7.0.1"), "outboundTag", "direct")), "10.7.0.1"))
            check("custom-tun-source-subnet", customRejected(rules(rule("source", java.util.Arrays.asList("10.7.0.0/30"), "outboundTag", "direct")), "10.7.0.1"))
            check("custom-tun-split-ports", customRejected(rules(rule("port", "1-52,54-32767", "source", java.util.Arrays.asList("10.7.0.1"), "outboundTag", "direct"), rule("port", "32768-65535", "source", java.util.Arrays.asList("10.7.0.1"), "outboundTag", "direct")), "10.7.0.1"))
            check("custom-tun-localip", customRejected(rules(rule("localIP", java.util.Arrays.asList("10.7.0.1"), "outboundTag", "direct")), "10.7.0.1"))
            // Same source is scoped when TUN is elsewhere (LAN-like).
            check("custom-tun-source-scoped-elsewhere", !(customRejected(rules(rule("port", "443", "source", java.util.Arrays.asList("10.7.0.1"), "outboundTag", "direct")), "172.19.0.1")))
            check("custom-tun-default-still-guarded", customRejected(rules(rule("source", java.util.Arrays.asList("172.19.0.1"), "outboundTag", "direct")), "172.19.0.1"))
            // clampOptions sanitizes tunAddrV4.
            var bad: XrayConfig.Options? = XrayConfig.Options()
            (bad)!!.tunAddrV4 = "not-an-ip"
            check("clamp-tun-addr", "172.19.0.1".equals((XrayConfig.clampOptions(bad))!!.tunAddrV4))
            var good: XrayConfig.Options? = XrayConfig.Options()
            (good)!!.tunAddrV4 = " 10.7.0.1 "
            check("clamp-tun-addr-keep", "10.7.0.1".equals((XrayConfig.clampOptions(good))!!.tunAddrV4))
            check("shallow-copy-tun", "10.7.0.1".equals((XrayConfig.shallowCopy(good))!!.tunAddrV4))
            // validateAll union blocked also for custom profiles.
            var custom: Profile? = Profile()
            (custom)!!.protocol = "custom"
            (custom)!!.name = "c"
            ((custom)!!.params)!!.put("rawConfig", "{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\"}]}")
            var o: XrayConfig.Options? = XrayConfig.Options()
            var h1: Routing.Rule? = Routing.Rule("h1", Routing.ACTION_DIRECT)
            ((h1)!!.ips)!!.add("0.0.0.0/1")
            (h1)!!.network = "tcp,udp"
            var h2: Routing.Rule? = Routing.Rule("h2", Routing.ACTION_DIRECT)
            ((h2)!!.ips)!!.add("128.0.0.0/1")
            (h2)!!.network = "tcp,udp"
            (o)!!.customRules = java.util.Arrays.asList(h1, h2)
            var rejected: Boolean = false
            try {
                XrayConfig.build(custom, o)
            } catch (e: IllegalArgumentException) {
                rejected = true
            }
            check("validateall-custom-profile", rejected)
            // MITM cert info: fingerprint/validity from generated cert.
            var g: CertGen.Generated? = CertGen.generate("IcyNG Personal CA")
            var info: CertGen.Info? = CertGen.info((g)!!.certPem)
            check("cert-info-fingerprint", ((((info)!!.fingerprint)!!.length == 95) && ((info)!!.fingerprint)!!.contains(":")))
            check("cert-info-validity", ((info)!!.validNow && ((info)!!.notAfterMs > (info)!!.notBeforeMs)))
            check("cert-info-der", (((info)!!.der)!!.size > 200))
            check("cert-info-garbage", ((CertGen.info("junk"))!!.fingerprint)!!.isEmpty())
            var g2: CertGen.Generated? = CertGen.generate("IcyNG Personal CA")
            check("cert-info-regen-differs", !(((info)!!.fingerprint)!!.equals((CertGen.info((g2)!!.certPem))!!.fingerprint)))
            // Subscription edit: stable id, HTTPS only, name kept.
            var sub: Subscription? = Subscription("https://example.com/sub")
            var id: String? = (sub)!!.id
            check("sub-edit-ok", (((((sub)!!.editNameAndUrl("My Sub", "https://example.com/other"))!!.isEmpty() && ((sub)!!.id)!!.equals(id)) && "My Sub".equals((sub)!!.displayTitle())) && ((sub)!!.url)!!.endsWith("/other")))
            check("sub-edit-http-rejected", (!(((sub)!!.editNameAndUrl("X", "http://example.com/sub"))!!.isEmpty()) && ((sub)!!.url)!!.endsWith("/other")))
            check("sub-edit-invalid-rejected", !(((sub)!!.editNameAndUrl("X", "not a url"))!!.isEmpty()))
            // Endpoint log marks from the real engine binary.
            check("ep-wg-selected", "162.159.192.1:2408".equals(AetherEngine.parseEndpointLog("[+] selected WireGuard endpoint 162.159.192.1:2408")))
            check("ep-masque-selected", "[2606:4700:d0::1]:443".equals(AetherEngine.parseEndpointLog("[+] selected MASQUE gateway [2606:4700:d0::1]:443")))
            check("ep-best-gateway", "162.159.193.2:8443".equals(AetherEngine.parseEndpointLog("[+] best gateway 162.159.193.2:8443 (12 ms)")))
            check("ep-candidate-ok", "162.159.192.9:2408".equals(AetherEngine.parseEndpointLog("[+] candidate ok 162.159.192.9:2408")))
            check("ep-cached-rejected", (AetherEngine.parseEndpointLog("[+] cached endpoint 162.159.192.1:2408"))!!.isEmpty())
            check("ep-none-rejected", (AetherEngine.parseEndpointLog("[-] no usable WireGuard endpoint found: x"))!!.isEmpty())
            // Edited subscription survives encode/decode: stable id,
            // user title and edit fields kept (v2.43).
            var d: StoreData.Data? = StoreData.Data()
            ((d)!!.subscriptions)!!.add(sub)
            var back: StoreData.Data? = StoreData.decode(StoreData.encode(d))
            check("sub-roundtrip-stable-id", ((((((back)!!.subscriptions)!!.size == 1) && ((((back)!!.subscriptions)!!.`get`(0))!!.id)!!.equals(id)) && "My Sub".equals((((back)!!.subscriptions)!!.`get`(0))!!.displayTitle())) && ((((back)!!.subscriptions)!!.`get`(0))!!.url)!!.endsWith("/other")))
            (System.out)!!.println((((("V243Test: " + passed) + " PASS, ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
