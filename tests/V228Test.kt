package com.ali.icyng

import java.util.*

open class V228Test {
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
        internal @JvmStatic fun prof(proto: String?, addr: String?, port: Int): Profile? {
            var p: Profile? = Profile()
            (p)!!.protocol = proto
            (p)!!.address = addr
            (p)!!.port = port
            (p)!!.name = proto
            (p)!!.id = (p)!!.computeId()
            return p
        }
        internal @JvmStatic fun custom(raw: String?): Profile? {
            var c: Profile? = prof("custom", "", 0)
            ((c)!!.params)!!.put("rawConfig", raw)
            return c
        }
        internal @JvmStatic fun throwsBuild(c: Profile?): Boolean {
            try {
                XrayConfig.build(c, XrayConfig.Options())
                return false
            } catch (e: IllegalArgumentException) {
                return true
            }
        }
        @JvmStatic fun main(a: Array<String?>?) {
            var base: String? = "\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}]"
            check("custom-dns53-direct-rejected", throwsBuild(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"port\":\"53\",\"outboundTag\":\"direct\"}]}}"))))
            check("custom-dns53-list-rejected", throwsBuild(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"port\":\"53,443\",\"outboundTag\":\"direct\"}]}}"))))
            check("custom-443-direct-scoped-kept", !(throwsBuild(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"domain\":[\"geosite:ir\"],\"port\":\"443\",\"outboundTag\":\"direct\"}]}}")))))
            // raw pin defeats consent insecure
            var c: Profile? = custom((("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{},\"streamSettings\":{\"tlsSettings\":{\"allowInsecure\":true,\"pinnedPeerCertSha256\":\"" + "a".repeat(64)) + "\"}}}]}"))
            ((c)!!.params)!!.put("user_allow_insecure", "1")
            var cc: String? = XrayConfig.build(c, XrayConfig.Options())
            check("custom-raw-pin-strips-insecure", (!((cc)!!.contains("allowInsecure")) && (cc)!!.contains("pinnedPeerCertSha256")))
            var c2: Profile? = custom("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{},\"streamSettings\":{\"tlsSettings\":{\"allowInsecure\":true}}}]}")
            ((c2)!!.params)!!.put("user_allow_insecure", "1")
            check("custom-consent-insecure-removed-nopin", throwsBuild(c2))
            // probe no inbounds
            var v: Profile? = prof("vless", "example.com", 443)
            (v)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((v)!!.params)!!.put("security", "tls")
            var probe: String? = XrayConfig.buildProbe(v, XrayConfig.Options())
            check("probe-no-socks-inbound", ((!((probe)!!.contains("socks-in")) && !((probe)!!.contains("http-in"))) && !((probe)!!.contains("10808"))))
            var normal: String? = XrayConfig.build(v, XrayConfig.Options())
            check("normal-has-socks-inbound", (normal)!!.contains("socks-in"))
            var cprobe: String? = XrayConfig.buildProbe(custom((("{" + base) + ",\"inbounds\":[{\"tag\":\"mixed-in\",\"protocol\":\"mixed\",\"port\":10808}]}")), XrayConfig.Options())
            check("custom-probe-no-inbounds", (!((cprobe)!!.contains("mixed-in")) && !((cprobe)!!.contains("socks-in"))))
            // detour consent
            var main: Profile? = prof("vless", "example.com", 443)
            (main)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((main)!!.params)!!.put("security", "tls")
            ((main)!!.params)!!.put("detour_protocol", "trojan")
            ((main)!!.params)!!.put("detour_address", "hop.example")
            ((main)!!.params)!!.put("detour_port", "443")
            ((main)!!.params)!!.put("detour_credential", "pass")
            ((main)!!.params)!!.put("detour_param_allowInsecure", "1")
            ((main)!!.params)!!.put("detour_param_security", "tls")
            check("detour-no-consent-unconnectable", (((main)!!.detourProfile() == null) || !((main)!!.isConnectable())))
            ((main)!!.params)!!.put("user_allow_insecure", "1")
            var d: Profile? = (main)!!.detourProfile()
            check("detour-consent-propagates", ((d == null) && !((main)!!.isConnectable()))) // row33: consent cannot bypass pin on Xray hop
            // sub id recomputed, supplied id ignored
            var m: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (m)!!.put("url", "https://example.com/sub")
            (m)!!.put("id", "crafted-id")
            var s: Subscription? = StoreData.subFromMap(m)
            check("sub-id-recomputed", (((s)!!.id)!!.equals(Subscription.idForUrl("https://example.com/sub")) && !(((s)!!.id)!!.equals("crafted-id"))))
            (System.out)!!.println((((("V228: " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
