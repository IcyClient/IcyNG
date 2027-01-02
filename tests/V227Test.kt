package com.ali.icyng

import java.util.*

open class V227Test {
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
            // catch-all bypasses
            check("catchall-mixed-scoped", throwsBuild(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"domain\":[\"regexp:.*\",\"geosite:ir\"],\"outboundTag\":\"direct\"}]}}"))))
            check("catchall-fullport", throwsBuild(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"port\":\"0-65535\",\"network\":\"tcp,udp\",\"outboundTag\":\"direct\"}]}}"))))
            check("catchall-inbound-only", throwsBuild(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"inboundTag\":[\"tun-in\"],\"outboundTag\":\"direct\"}]}}"))))
            check("catchall-frag-tag-spoof", throwsBuild(custom("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}},{\"tag\":\"finalMask-direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"ip\":[\"0.0.0.0/0\"],\"outboundTag\":\"finalMask-direct\"}]}}")))
            check("scoped-geoip-kept", !(throwsBuild(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"ip\":[\"geoip:ir\"],\"outboundTag\":\"direct\"}]}}")))))
            // DNS sanitize forms + inject missing + hosts
            var cc: String? = XrayConfig.build(custom((("{" + base) + ",\"dns\":{\"servers\":[\"https://192.168.1.1/dns-query\",\"tcp://127.0.0.1\",\"localhost:53\",\"[::1]:53\",\"0.0.0.0\",\"https://dns.example/dns-query\"],\"hosts\":{\"x.example\":\"192.168.0.5\",\"y.example\":\"8.8.8.8\"}}}")), XrayConfig.Options())
            check("dns-local-forms-replaced", (((((!((cc)!!.contains("192.168.1.1")) && !((cc)!!.contains("tcp://127"))) && !((cc)!!.contains("localhost:53"))) && !((cc)!!.contains("[::1]"))) && !((cc)!!.contains("\"0.0.0.0\""))) && (cc)!!.contains("dns.example")))
            check("dns-hosts-local-removed", (!((cc)!!.contains("192.168.0.5")) && (cc)!!.contains("8.8.8.8")))
            var cc2: String? = XrayConfig.build(custom((("{" + base) + "}")), XrayConfig.Options())
            check("dns-injected-when-missing", ((cc2)!!.contains("\"dns\"") && (cc2)!!.contains("https://8.8.8.8/dns-query")))
            // policy stats forced
            var cc3: String? = XrayConfig.build(custom((("{" + base) + ",\"policy\":{\"system\":{\"statsOutboundUplink\":false}}}")), XrayConfig.Options())
            check("policy-stats-forced", ((cc3)!!.contains("\"statsOutboundUplink\":true") && (cc3)!!.contains("\"statsOutboundDownlink\":true")))
            // iran direct wrong outbound
            var cc4: String? = XrayConfig.build(custom("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}},{\"tag\":\"direct\",\"protocol\":\"blackhole\"}],\"routing\":{\"rules\":[{\"domain\":[\"geosite:category-ir\"],\"outboundTag\":\"block\"},{\"ip\":[\"geoip:ir\"],\"outboundTag\":\"block\"}]}}"), XrayConfig.Options())
            check("iran-direct-real-direct", ((cc4)!!.contains("geoip:ir") && (cc4)!!.contains("\"protocol\":\"direct\"")))
            // pin emitters
            var v: Profile? = prof("vless", "example.com", 443)
            (v)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((v)!!.params)!!.put("security", "tls")
            ((v)!!.params)!!.put("pinSHA256", "x")
            ((v)!!.params)!!.put("user_allow_insecure", "1")
            check("xray-invalid-pin-insecure-removed", throwsBuild(v))
            var v2: Profile? = prof("vless", "example.com", 443)
            (v2)!!.credential = (v)!!.credential
            ((v2)!!.params)!!.put("security", "tls")
            ((v2)!!.params)!!.put("pinSHA256", "a".repeat(64))
            ((v2)!!.params)!!.put("user_allow_insecure", "1")
            var vc2: String? = XrayConfig.build(v2, XrayConfig.Options())
            check("xray-valid-pin-no-insecure", ((vc2)!!.contains("pinnedPeerCertSha256") && !((vc2)!!.contains("allowInsecure"))))
            var tu: Profile? = prof("trojan", "example.com", 443)
            (tu)!!.credential = "pass"
            ((tu)!!.params)!!.put("security", "tls")
            ((tu)!!.params)!!.put("pinSHA256", "x")
            ((tu)!!.params)!!.put("insecure", "1")
            ((tu)!!.params)!!.put("user_allow_insecure", "1")
            check("invalid-pin-not-valid-or-connectable", (!((tu)!!.hasValidPin()) && !((tu)!!.isConnectable())))
            // security case
            var h: Profile? = prof("http", "example.com", 443)
            ((h)!!.params)!!.put("security", "TLS")
            check("http-TLS-uppercase", (XrayConfig.build(h, XrayConfig.Options()))!!.contains("tlsSettings"))
            check("http-TLS-not-plain", !(((h)!!.unsafeReasons())!!.contains("plain-proxy")))
            // vmess scy none
            var vm: Profile? = prof("vmess", "example.com", 443)
            ((vm)!!.params)!!.put("security", "none")
            ((vm)!!.params)!!.put("scy", "none")
            check("vmess-scy-none-unsafe", ((vm)!!.unsafeReasons())!!.contains("no-security"))
            var vm2: Profile? = prof("vmess", "example.com", 443)
            ((vm2)!!.params)!!.put("security", "none")
            ((vm2)!!.params)!!.put("scy", "auto")
            check("vmess-scy-auto-ok", !(((vm2)!!.unsafeReasons())!!.contains("no-security")))
            // dns-in upstream rule before iran direct
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.iranBypass = true
            (o)!!.lanBypass = true
            var dc: String? = XrayConfig.build(v2, o)
            check("dns-in-rule-present", (dc)!!.contains("\"inboundTag\":[\"dns-in\"]"))
            check("dns-in-before-iran", ((dc)!!.indexOf("dns-in") < (dc)!!.indexOf("geoip:ir")))
            // stats custom tag
            var st: LongArray? = Health.sumProxyStats("frag,uplink,100;frag,downlink,200;direct,uplink,50;dns-out,uplink,9")
            check("stats-custom-tag", ((((st)!![0] == (100).toLong()) && ((st)!![1] == (200).toLong())) && Health.statsHasProxyTag("mitm,uplink,1")))
            // perApp corrupt + copy dropped
            check("perapp-wrong-shape-corrupt", StoreData.isCorrupt("{\"profiles\":[],\"perApp\":\"allow\"}"))
            check("perapp-packages-wrong-corrupt", StoreData.isCorrupt("{\"profiles\":[],\"perApp\":{\"mode\":\"allow\",\"packages\":\"com.x\"}}"))
            var pa: Routing.PerApp? = Routing.PerApp()
            (pa)!!.dropped = 3
            check("perapp-copy-dropped", (((pa)!!.copy())!!.dropped == 3))
            // subscription fragment + headers preserve
            var s: Subscription? = Subscription()
            (s)!!.url = "https://example.com/sub#My%20Title"
            check("sub-fragment-title", "My Title".equals((s)!!.displayTitle()))
            var h1: MutableMap<String?, String?>? = HashMap<String?, String?>()
            (h1)!!.put("announce", "hello")
            (h1)!!.put("support-url", "https://example.com/help")
            (h1)!!.put("device-limit", "3")
            (s)!!.applyHeaders(h1)
            (s)!!.applyHeaders(HashMap<String?, String?>())
            check("sub-headers-preserved", (("hello".equals((s)!!.announce) && ((s)!!.supportUrl)!!.contains("example.com")) && ((s)!!.deviceLimit == 3)))
            // detour broken via json import: dialerProxy to insecure trojan
            var json: String? = "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":443,\"users\":[{\"id\":\"11111111-1111-1111-1111-111111111111\"}]}]},\"streamSettings\":{\"security\":\"tls\",\"sockopt\":{\"dialerProxy\":\"hop\"}}},{\"tag\":\"hop\",\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"hop.example\",\"port\":443,\"password\":\"pw\"}]},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"allowInsecure\":true}}}]}"
            var imp: MutableList<Profile?>? = Profile.parseJsonImport(json)
            var anyBroken: Boolean = false
            __loop1@ for (p in (imp)!!) {
                if ("unsupported:detour".equals((p)!!.connectability())) {
                    anyBroken = true
                }
            }
            check("detour-insecure-hop-unsupported", anyBroken)
            // scan ipVersion
            var fld: AetherEditor.Fields? = AetherEditor.Fields()
            (fld)!!.ipVersion = "v4"
            (fld)!!.protocol = "wg"
            check("scan-v6-apply-both", (AetherEditor.applyScannedEndpoint(fld, "[2001:db8::1]:443", (50).toLong()) && "both".equals((fld)!!.ipVersion)))
            // dynamic contrast
            check("oncolor-pastel-black", ((Theme.onColorFor((0xFFD0BCFF).toInt()) == (0xFF000000).toInt()) && (Theme.contrast(Theme.onColorFor((0xFFD0BCFF).toInt()), (0xFFD0BCFF).toInt()) >= 4.5)))
            check("oncolor-darkblue-white", (Theme.onColorFor((0xFF1D4ED8).toInt()) == (0xFFFFFFFF).toInt()))
            (System.out)!!.println((((("V227: " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
