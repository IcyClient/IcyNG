package com.ali.icyng

import java.util.*

open class V285BTest {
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
        internal @JvmStatic fun vlessP(addr: String?): Profile? {
            return Profile.parse("vless://11111111-1111-4111-8111-111111111111@" + addr + ":443?security=tls&sni=" + addr + "#dns")
        }
        internal @JvmStatic fun dnsCfg(p: Profile?, o: XrayConfig.Options?): String? {
            return XrayConfig.build(p, o)
        }
        internal @JvmStatic fun rule(action: String?, vararg doms: String?): Routing.Rule? {
            var r: Routing.Rule? = Routing.Rule("t", action)
            ((r)!!.domains)!!.addAll((java.util.Arrays.asList(*(doms)!!))!!)
            return r
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // --- Routing matcher canonical (v2.85)
            check("canon-domain-matcher", "domain:example.com".equals(Routing.canonicalDomainMatcher("Domain:Example.COM.")))
            check("canon-preset-ir-preserved", "domain:.ir".equals(Routing.canonicalDomainMatcher("domain:.ir")))
            check("canon-keyword-geosite", ("keyword:ads".equals(Routing.canonicalDomainMatcher("KEYWORD:ADS")) && "geosite:category-ir".equals(Routing.canonicalDomainMatcher("GEOSITE:Category-IR"))))
            check("canon-regexp-pattern-preserved", "regexp:\\S+\\.ir\$".equals(Routing.canonicalDomainMatcher("REGEXP:\\S+\\.ir\$")))
            check("canon-ip-matcher", (("geoip:ir".equals(Routing.canonicalIpMatcher("GEOIP:IR")) && "10.0.0.0/8".equals(Routing.canonicalIpMatcher("10.0.0.0/08"))) && "0.0.0.0/0".equals(Routing.canonicalIpMatcher("0.0.0.0/00"))))
            check("canon-ports-merge", ("80,443".equals(Routing.canonicalPorts("443, 0443, +80")) && "80-90,443".equals(Routing.canonicalPorts("443,85-90,80-86"))))
            check("canon-network", ("tcp,udp".equals(Routing.canonicalNetwork("TCP, udp")) && "tcp,udp".equals(Routing.canonicalNetwork("udp,tcp"))))
            // fromMap: usable non-canonical rule is stored canonical and
            // stays enabled instead of being disabled / never matching.
            var m: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (m)!!.put("action", "block")
            (m)!!.put("domains", java.util.Arrays.asList("Domain:Example.COM.", "KEYWORD:ADS", "GEOSITE:Category-IR"))
            (m)!!.put("ips", java.util.Arrays.asList("GEOIP:IR", "10.0.0.0/08"))
            (m)!!.put("ports", "443, 80")
            (m)!!.put("network", "TCP, udp")
            var fm: Routing.Rule? = Routing.Rule.fromMap(m)
            check("frommap-canonical-enabled", (((((fm)!!.enabled && ((fm)!!.domains)!!.equals(java.util.Arrays.asList("domain:example.com", "keyword:ads", "geosite:category-ir"))) && ((fm)!!.ips)!!.equals(java.util.Arrays.asList("geoip:ir", "10.0.0.0/8"))) && ((fm)!!.ports)!!.equals("80,443")) && ((fm)!!.network)!!.equals("tcp,udp")))
            // Trailing dot / IDN are the same destination offline.
            check("match-trailing-dot", (((Routing.evaluate(java.util.Arrays.asList(rule("block", "domain:example.com.")), "example.com", "", 443, "tcp"))!!.verdict == Routing.Verdict.MATCH) && ((Routing.evaluate(java.util.Arrays.asList(rule("block", "full:example.com")), "example.com.", "", 443, "tcp"))!!.verdict == Routing.Verdict.MATCH)))
            var idn: String? = "domain:مثال.ir"
            check("idn-validate-match", (((Routing.validate(rule("block", idn)))!!.isEmpty() && ((Routing.evaluate(java.util.Arrays.asList(rule("block", idn)), "xn--mgbh0fb.ir", "", 443, "tcp"))!!.verdict == Routing.Verdict.MATCH)) && "domain:xn--mgbh0fb.ir".equals(Routing.canonicalDomainMatcher(idn))))
            // Leading-zero IPv4 is ambiguous (octal vs decimal) and the
            // core rejects it: validate must refuse, fromMap disables.
            var lz: Routing.Rule? = Routing.Rule("t", "direct")
            ((lz)!!.ips)!!.add("010.0.0.0/8")
            check("leading-zero-ipv4-rejected", "bad-ip".equals(Routing.validate(lz)))
            // Universal spelling cannot bypass catch-all-direct.
            var uni: Routing.Rule? = Routing.Rule("t", "direct")
            ((uni)!!.ips)!!.add("0.0.0.0/00")
            check("universal-cidr-spelling", "catch-all-direct".equals(Routing.validate(uni)))
            var uniNet: Routing.Rule? = rule("direct", "regexp:.*")
            (uniNet)!!.network = "TCP, UDP"
            check("universal-network-spelling", "catch-all-direct".equals(Routing.validate(uniNet)))
            // Port 0 stays invalid (Serverless redirect :0 is a custom
            // config field, never a user routing port).
            var p0: Routing.Rule? = rule("block", "domain:example.com")
            (p0)!!.ports = "0"
            check("port-zero-rejected", "bad-port".equals(Routing.validate(p0)))
            // --- Xray DNS hosts/split/scoped (kept engine)
            var baseO: XrayConfig.Options? = XrayConfig.Options()
            var base: String? = dnsCfg(vlessP("example.com"), baseO)
            check("dns-no-hosts-by-default", !((base)!!.contains("\"hosts\":{")))
            var hostsO: XrayConfig.Options? = XrayConfig.Options()
            (hostsO)!!.dnsHosts = "example.com=203.0.113.7,x.redirect=198.51.100.9,router=192.168.1.1"
            var hosts: String? = dnsCfg(vlessP("example.com"), hostsO)
            check("dns-hosts-predefined", (((hosts)!!.contains("\"hosts\":{") && (hosts)!!.contains("\"example.com\":\"203.0.113.7\"")) && (hosts)!!.contains("\"x.redirect\":\"198.51.100.9\"") && (hosts)!!.contains("\"router\":\"192.168.1.1\"")))
            var splitO: XrayConfig.Options? = XrayConfig.Options()
            (splitO)!!.splitDns = java.util.Arrays.asList("domain:example.com,full:api.example.net=9.9.9.9", "domain:.ir=localhost")
            var split: String? = dnsCfg(vlessP("example.com"), splitO)
            check("dns-split-servers", (((split)!!.contains("\"address\":\"9.9.9.9\"") && (split)!!.contains("domain:example.com")) && (split)!!.contains("full:api.example.net") && (split)!!.contains("\"skipFallback\":true")))
            var scopedO: XrayConfig.Options? = XrayConfig.Options()
            (scopedO)!!.iranBypass = true
            (scopedO)!!.directDns = "localhost"
            (scopedO)!!.localDns = true
            var scoped: String? = dnsCfg(vlessP("example.com"), scopedO)
            check("dns-scoped-direct-ir", ((scoped)!!.contains("geosite:category-ir") && (scoped)!!.contains("\"tag\":\"direct-dns\"")))
            var noIranO: XrayConfig.Options? = XrayConfig.Options()
            (noIranO)!!.iranBypass = false
            (noIranO)!!.directDns = "localhost"
            var noIran: String? = dnsCfg(vlessP("example.com"), noIranO)
            check("dns-scoped-off-without-iran", !((noIran)!!.contains("\"tag\":\"direct-dns\"")))
            var dohO: XrayConfig.Options? = XrayConfig.Options()
            (dohO)!!.dnsServer = "https://dns.example.net:8443/dns-query"
            check("dns-doh-in-config", (dnsCfg(vlessP("example.com"), dohO))!!.contains("https://dns.example.net:8443/dns-query"))
            // Serverless guard: a *.redirect-style pinned name is a
            // public, non-private host in every helper on this path.
            check("serverless-redirect-host-helpers", ((!(Routing.privateLiteralHost("x.redirect")) && !(Routing.isPrivateIp("198.51.100.9"))) && Routing.isIpLiteral("198.51.100.9")))
            (System.out)!!.println((((("V285B: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
