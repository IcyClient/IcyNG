package com.ali.icyng

import java.util.*

open class V226Test {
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
        @JvmStatic fun main(a: Array<String?>?) {
            // v2.97: loopback and LAN SOCKS both authenticated.
            var v: Profile? = prof("vless", "example.com", 443)
            (v)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((v)!!.params)!!.put("security", "tls")
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.lanShare = true
            (o)!!.proxyUser = "u"
            (o)!!.proxyPass = "p"
            var cfg: String? = XrayConfig.build(v, o)
            var socksIn: Int = (cfg)!!.indexOf("\"tag\":\"socks-in\"")
            var socksLan: Int = (cfg)!!.indexOf("\"tag\":\"socks-lan\"")
            check("loopback-auth", ((cfg)!!.substring(socksIn, socksLan))!!.contains("\"auth\":\"password\"") && !((cfg)!!.substring(socksIn, socksLan))!!.contains("\"auth\":\"noauth\""))
            check("lan-auth", ((cfg)!!.substring(socksLan))!!.contains("\"auth\":\"password\""))
            // user without pass rejected
            var threw: Boolean = false
            try {
                var o2: XrayConfig.Options? = XrayConfig.Options()
                (o2)!!.proxyUser = "u"
                XrayConfig.build(v, o2)
            } catch (e: IllegalArgumentException) {
                threw = true
            }
            check("user-without-pass-rejected", threw)
            // reserved socks port clamped away from engine ports
            var o3: XrayConfig.Options? = XrayConfig.Options()
            (o3)!!.socksPort = 1819
            (o3)!!.httpPort = 1820
            XrayConfig.clampOptions(o3)
            check("reserved-ports-clamped", (((o3)!!.socksPort == 10808) && ((o3)!!.httpPort == 10809)))
            // custom: verify cert stripped, catch-all direct rejected, local dns replaced
            var c: Profile? = prof("custom", "", 0)
            ((c)!!.params)!!.put("rawConfig", "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"certificates\":[{\"usage\":\"verify\",\"certificate\":[\"MIIB\"]}]}}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"dns\":{\"servers\":[\"127.0.0.1\",\"https://dns.example/dns-query\"]},\"routing\":{\"rules\":[{\"type\":\"field\",\"ip\":[\"geoip:ir\"],\"outboundTag\":\"direct\"}]}}")
            var cc: String? = XrayConfig.build(c, XrayConfig.Options())
            check("custom-verify-cert-stripped", !((cc)!!.contains("MIIB")))
            check("custom-local-dns-replaced", (!((cc)!!.contains("127.0.0.1\",\"https")) && (cc)!!.contains("https://8.8.8.8/dns-query")))
            check("custom-scoped-direct-kept", (cc)!!.contains("geoip:ir"))
            var c2: Profile? = prof("custom", "", 0)
            ((c2)!!.params)!!.put("rawConfig", "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"ip\":[\"0.0.0.0/0\"],\"outboundTag\":\"direct\"}]}}")
            threw = false
            try {
                XrayConfig.build(c2, XrayConfig.Options())
            } catch (e: IllegalArgumentException) {
                threw = true
            }
            check("custom-catchall-direct-rejected", threw)
            // invalid pin does not count
            var hy: Profile? = prof("hysteria2", "example.com", 443)
            ((hy)!!.params)!!.put("insecure", "1")
            ((hy)!!.params)!!.put("pinSHA256", "x")
            check("invalid-pin-not-ready", !("ready".equals((hy)!!.connectability())))
            check("valid-pin-hex", Profile.validPin("a".repeat(64)))
            check("invalid-pin-x", !(Profile.validPin("x")))
            // dns_inside unsafe reason
            var ae: Profile? = prof("aether", "example.com", 443)
            ((ae)!!.params)!!.put("dns_inside", "0")
            check("dns-inside-unsafe", ((ae)!!.unsafeReasons())!!.contains("dns-outside-tunnel"))
            // tactics upstream rejected
            var ae2: Profile? = prof("aether", "example.com", 443)
            ((ae2)!!.params)!!.put("psiphon_tactics", "{\"UpstreamProxy\":\"socks5://x\"}")
            check("tactics-upstream-rejected", "unsupported:psiphon-tactics".equals((ae2)!!.connectability()))
            // api localhost rejected
            var ae3: Profile? = prof("aether", "example.com", 443)
            ((ae3)!!.params)!!.put("api_address", "127.0.0.1:9999")
            check("api-localhost-rejected", "unsupported:aether-endpoint".equals((ae3)!!.connectability()))
            // ECH false rejected
            var ae4: Profile? = prof("aether", "example.com", 443)
            ((ae4)!!.params)!!.put("ech", "false")
            check("ech-false-rejected", "unsupported:aether-ech".equals((ae4)!!.connectability()))
            // redact bearer/jwt/private-key/long b64
            var r: String? = Health.redact(("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart private-key=abc123 secretKey: xyz " + "A".repeat(80)))
            check("redact-bearer-jwt", (((!((r)!!.contains("eyJ")) && !((r)!!.contains("abc123"))) && !((r)!!.contains("xyz"))) && !((r)!!.contains("A".repeat(80)))))
            // routing truncation counted
            var rm: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            var doms: MutableList<Any?>? = ArrayList<Any?>()
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 250)) {
                (doms)!!.add((("d" + i____loop1) + ".example.com"))
                i____loop1++
            }
            (rm)!!.put("domains", doms)
            (rm)!!.put("ports", "1".repeat(200))
            var rule: Routing.Rule? = Routing.Rule.fromMap(rm)
            check("rule-truncation-counted", ((rule)!!.dropped >= 51))
            // scan cap on dead network
            var ss: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            check("scan-single-session-samples", !((ss)!!.enoughCandidates(1)))
            (System.out)!!.println((((("V226: " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
