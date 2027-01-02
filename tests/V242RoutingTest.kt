package com.ali.icyng

import java.util.*

open class V242RoutingTest {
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
        // ---- custom config helpers (style of V239Test) ----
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
        internal @JvmStatic fun customRejected(rules: MutableList<Any?>?, bals: MutableList<Any?>?): Boolean {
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
            if ((bals != null)) {
                (routing)!!.put("balancers", bals)
            }
            (cfg)!!.put("routing", routing)
            try {
                XrayConfig.rejectCatchAllDirect(cfg)
                return false
            } catch (e: IllegalArgumentException) {
                return true
            }
        }
        internal @JvmStatic fun rules(vararg rs: MutableMap<String?, Any?>?): MutableList<Any?>? {
            return ArrayList<Any?>(java.util.Arrays.asList(*(rs)!!))
        }
        // ---- user routing helpers ----
        internal @JvmStatic fun rr(name: String?, action: String?, domains: Array<String?>?, ips: Array<String?>?, ports: String?, network: String?): Routing.Rule? {
            var r: Routing.Rule? = Routing.Rule(name, action)
            if ((domains != null)) {
                ((r)!!.domains)!!.addAll((java.util.Arrays.asList(*(domains)!!))!!)
            }
            if ((ips != null)) {
                ((r)!!.ips)!!.addAll((java.util.Arrays.asList(*(ips)!!))!!)
            }
            (r)!!.ports = ports
            (r)!!.network = network
            return r
        }
        internal @JvmStatic fun ruleMap(domains: Array<String?>?, ips: Array<String?>?, ports: String?, network: String?): MutableMap<String?, Any?>? {
            var m: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (m)!!.put("name", "bk")
            (m)!!.put("action", "direct")
            (m)!!.put("enabled", true)
            (m)!!.put("domains", (if ((domains == null)) ArrayList<Any?>() else java.util.Arrays.asList(*(domains)!!)))
            (m)!!.put("ips", (if ((ips == null)) ArrayList<Any?>() else java.util.Arrays.asList(*(ips)!!)))
            (m)!!.put("ports", ports)
            (m)!!.put("network", network)
            return m
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // ===== custom config: split-port + source TUN / all-source =====
            // First port half excludes 53 so rejection is proven by the
            // catch-all union, not the separate DNS-direct rule.
            check("custom-split-ports", customRejected(rules(rule("port", "1-52,54-32767", "outboundTag", "direct"), rule("port", "32768-65535", "outboundTag", "direct")), null))
            check("custom-split-ports-source-tun", customRejected(rules(rule("port", "1-52,54-32767", "source", java.util.Arrays.asList("172.19.0.1"), "outboundTag", "direct"), rule("port", "32768-65535", "source", java.util.Arrays.asList("172.19.0.1"), "outboundTag", "direct")), null))
            check("custom-split-ports-source-tun-subnet-broader", customRejected(rules(rule("port", "1-52,54-32767", "source", java.util.Arrays.asList("172.19.0.0/30"), "outboundTag", "direct"), rule("port", "32768-65535", "source", java.util.Arrays.asList("172.16.0.0/12"), "outboundTag", "direct")), null))
            check("custom-split-ports-source-all", customRejected(rules(rule("port", "1-52,54-32767", "source", java.util.Arrays.asList("0.0.0.0/0"), "outboundTag", "direct"), rule("port", "32768-65535", "source", java.util.Arrays.asList("0.0.0.0/0"), "outboundTag", "direct")), null))
            check("custom-split-ports-source-tun-v6", customRejected(rules(rule("port", "1-52,54-32767", "source", java.util.Arrays.asList("fdfe:dcba:9876::1"), "outboundTag", "direct"), rule("port", "32768-65535", "source", java.util.Arrays.asList("fdfe:dcba:9876::/126"), "outboundTag", "direct")), null))
            check("custom-split-ports-source-geoip-private", customRejected(rules(rule("port", "1-52,54-32767", "source", java.util.Arrays.asList("geoip:private"), "outboundTag", "direct"), rule("port", "32768-65535", "source", java.util.Arrays.asList("geoip:private"), "outboundTag", "direct")), null))
            check("custom-source-tun-single", customRejected(rules(rule("source", java.util.Arrays.asList("172.19.0.1"), "outboundTag", "direct")), null))
            check("custom-source-tun-subnet-single", customRejected(rules(rule("source", java.util.Arrays.asList("172.19.0.0/30"), "outboundTag", "direct")), null))
            check("custom-source-all-single", customRejected(rules(rule("source", java.util.Arrays.asList("::/0"), "outboundTag", "direct")), null))
            check("custom-source-tun-tcp-single", customRejected(rules(rule("source", java.util.Arrays.asList("172.19.0.1"), "network", "tcp", "outboundTag", "direct")), null))
            check("custom-localip-tun-single", customRejected(rules(rule("localIP", java.util.Arrays.asList("172.19.0.1"), "outboundTag", "direct")), null))
            check("custom-split-ports-regexp-beside-scoped", customRejected(rules(rule("port", "1-52,54-32767", "domain", java.util.Arrays.asList("regexp:.*", "domain:example.com"), "outboundTag", "direct"), rule("port", "32768-65535", "domain", java.util.Arrays.asList("regexp:.*", "domain:example.com"), "outboundTag", "direct")), null))
            check("custom-split-ports-geoip-all-beside-scoped", customRejected(rules(rule("port", "1-52,54-32767", "ip", java.util.Arrays.asList("geoip:all", "geoip:ir"), "outboundTag", "direct"), rule("port", "32768-65535", "ip", java.util.Arrays.asList("geoip:all", "geoip:ir"), "outboundTag", "direct")), null))
            var bal: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (bal)!!.put("tag", "bal")
            (bal)!!.put("selector", java.util.Arrays.asList("direct"))
            check("custom-split-ports-source-tun-balancer", customRejected(rules(rule("port", "1-52,54-32767", "source", java.util.Arrays.asList("172.19.0.1"), "outboundTag", "direct"), rule("port", "32768-65535", "source", java.util.Arrays.asList("172.19.0.1"), "balancerTag", "bal")), java.util.Arrays.asList(bal)))
            // ===== custom config: legitimate scoped direct stays =====
            check("custom-geoip-ir-ok", !(customRejected(rules(rule("ip", java.util.Arrays.asList("geoip:ir"), "outboundTag", "direct")), null)))
            check("custom-domain-ok", !(customRejected(rules(rule("domain", java.util.Arrays.asList("domain:example.com"), "outboundTag", "direct")), null)))
            check("custom-split-ports-domain-scoped-ok", !(customRejected(rules(rule("port", "1-52,54-32767", "domain", java.util.Arrays.asList("domain:example.com"), "outboundTag", "direct"), rule("port", "32768-65535", "domain", java.util.Arrays.asList("domain:example.com"), "outboundTag", "direct")), null)))
            check("custom-split-ports-geoip-ir-ok", !(customRejected(rules(rule("port", "1-52,54-32767", "ip", java.util.Arrays.asList("geoip:ir"), "outboundTag", "direct"), rule("port", "32768-65535", "ip", java.util.Arrays.asList("geoip:ir"), "outboundTag", "direct")), null)))
            check("custom-source-lan-ok", !(customRejected(rules(rule("source", java.util.Arrays.asList("192.168.1.0/24"), "outboundTag", "direct")), null)))
            check("custom-split-ports-source-lan-ok", !(customRejected(rules(rule("port", "1-52,54-32767", "source", java.util.Arrays.asList("192.168.1.0/24"), "outboundTag", "direct"), rule("port", "32768-65535", "source", java.util.Arrays.asList("192.168.1.0/24"), "outboundTag", "direct")), null)))
            check("custom-source-tun-geoip-ir-ok", !(customRejected(rules(rule("source", java.util.Arrays.asList("172.19.0.1"), "ip", java.util.Arrays.asList("geoip:ir"), "outboundTag", "direct")), null)))
            check("custom-source-tun-domain-ok", !(customRejected(rules(rule("source", java.util.Arrays.asList("172.19.0.1"), "domain", java.util.Arrays.asList("domain:example.com"), "outboundTag", "direct")), null)))
            check("custom-source-tun-port443-ok", !(customRejected(rules(rule("source", java.util.Arrays.asList("172.19.0.1"), "port", "443", "outboundTag", "direct")), null)))
            check("custom-regexp-scoped-ok", !(customRejected(rules(rule("domain", java.util.Arrays.asList("regexp:.*\\.ir\$"), "outboundTag", "direct")), null)))
            check("custom-split-ports-proxy-ok", !(customRejected(rules(rule("port", "1-52,54-32767", "source", java.util.Arrays.asList("172.19.0.1"), "outboundTag", "proxy"), rule("port", "32768-65535", "source", java.util.Arrays.asList("172.19.0.1"), "outboundTag", "proxy")), null)))
            // ===== user routing: universal beside scoped =====
            var rx: Routing.Rule? = rr("rx", "direct", arrayOf("regexp:.*", "domain:example.com"), null, "", "")
            check("routing-regexp-beside-scoped", ("catch-all-direct".equals(Routing.validate(rx)) && Routing.isCatchAll(rx)))
            check("routing-regexp-beside-scoped-frommap-disabled", !((Routing.Rule.fromMap(ruleMap(arrayOf("regexp:.*", "domain:example.com"), null, "", "")))!!.enabled))
            var ga: Routing.Rule? = rr("ga", "direct", null, arrayOf("geoip:all", "geoip:ir"), "", "")
            check("routing-geoip-all-beside-scoped", "catch-all-direct".equals(Routing.validate(ga)))
            check("routing-geoip-all-frommap-disabled", !((Routing.Rule.fromMap(ruleMap(null, arrayOf("geoip:all", "geoip:ir"), "", "")))!!.enabled))
            var halvesBeside: Routing.Rule? = rr("hb", "direct", null, arrayOf("0.0.0.0/1", "128.0.0.0/1", "geoip:ir"), "", "")
            check("routing-cidr-halves-beside-geoip-ir", "catch-all-direct".equals(Routing.validate(halvesBeside)))
            // ===== user routing: CIDR x network union =====
            var ht: Routing.Rule? = rr("ht", "direct", null, arrayOf("0.0.0.0/1", "128.0.0.0/1"), "", "tcp")
            var hu: Routing.Rule? = rr("hu", "direct", null, arrayOf("0.0.0.0/1", "128.0.0.0/1"), "", "udp")
            var halvesNet: MutableList<Routing.Rule?>? = ArrayList<Routing.Rule?>(java.util.Arrays.asList(ht, hu))
            check("routing-cidr-halves-tcp-udp", "catch-all-direct".equals(Routing.validateAll(halvesNet)))
            check("routing-cidr-halves-tcp-udp-disabled", (((Routing.disableCatchAllUnion(halvesNet) == 2) && !((ht)!!.enabled)) && !((hu)!!.enabled)))
            var q1: Routing.Rule? = rr("q1", "direct", null, arrayOf("0.0.0.0/1"), "", "tcp")
            var q2: Routing.Rule? = rr("q2", "direct", null, arrayOf("128.0.0.0/1"), "", "tcp")
            var q3: Routing.Rule? = rr("q3", "direct", null, arrayOf("0.0.0.0/1"), "", "udp")
            var q4: Routing.Rule? = rr("q4", "direct", null, arrayOf("128.0.0.0/1"), "", "udp")
            var scopedDom: Routing.Rule? = rr("sd", "direct", arrayOf("domain:example.com"), null, "", "")
            var quarters: MutableList<Routing.Rule?>? = ArrayList<Routing.Rule?>(java.util.Arrays.asList(q1, q2, q3, q4, scopedDom))
            check("routing-cidr-quarters-network", "catch-all-direct".equals(Routing.validateAll(quarters)))
            check("routing-cidr-quarters-disabled-scoped-stays", ((((Routing.disableCatchAllUnion(quarters) == 4) && !((q1)!!.enabled)) && !((q4)!!.enabled)) && (scopedDom)!!.enabled))
            var h6t: Routing.Rule? = rr("h6t", "direct", null, arrayOf("::/1", "8000::/1"), "", "tcp")
            var h6u: Routing.Rule? = rr("h6u", "direct", null, arrayOf("::/1", "8000::/1"), "", "udp")
            check("routing-cidr6-halves-tcp-udp", "catch-all-direct".equals(Routing.validateAll(java.util.Arrays.asList(h6t, h6u))))
            // CIDR half x port half quarters
            var cross: MutableList<Routing.Rule?>? = java.util.Arrays.asList(rr("c1", "direct", null, arrayOf("0.0.0.0/1"), "1-32767", ""), rr("c2", "direct", null, arrayOf("0.0.0.0/1"), "32768-65535", ""), rr("c3", "direct", null, arrayOf("128.0.0.0/1"), "1-32767", ""), rr("c4", "direct", null, arrayOf("128.0.0.0/1"), "32768-65535", ""))
            check("routing-cidr-port-cross-quarters", "catch-all-direct".equals(Routing.validateAll(cross)))
            // split ports behind universal-beside-scoped categories
            check("routing-split-ports-regexp-beside-scoped", "catch-all-direct".equals(Routing.validateAll(java.util.Arrays.asList(rr("s1", "direct", arrayOf("regexp:.*", "domain:example.com"), null, "1-32767", ""), rr("s2", "direct", arrayOf("regexp:.*", "domain:example.com"), null, "32768-65535", "")))))
            check("routing-split-ports-geoip-all-beside-scoped", "catch-all-direct".equals(Routing.validateAll(java.util.Arrays.asList(rr("s3", "direct", null, arrayOf("geoip:all", "geoip:ir"), "1-32767", ""), rr("s4", "direct", null, arrayOf("geoip:all", "geoip:ir"), "32768-65535", "")))))
            // backup decode path: quarters survive fromMap, union disables
            var backup: MutableList<Routing.Rule?>? = ArrayList<Routing.Rule?>()
            (backup)!!.add(Routing.Rule.fromMap(ruleMap(null, arrayOf("0.0.0.0/1"), "", "tcp")))
            (backup)!!.add(Routing.Rule.fromMap(ruleMap(null, arrayOf("128.0.0.0/1"), "", "tcp")))
            (backup)!!.add(Routing.Rule.fromMap(ruleMap(null, arrayOf("0.0.0.0/1"), "", "udp")))
            (backup)!!.add(Routing.Rule.fromMap(ruleMap(null, arrayOf("128.0.0.0/1"), "", "udp")))
            check("routing-backup-quarters-enabled-then-disabled", ((((backup)!!.stream())!!.allMatch({ r -> (r)!!.enabled }) && (Routing.disableCatchAllUnion(backup) == 4)) && ((backup)!!.stream())!!.noneMatch({ r -> (r)!!.enabled })))
            // ===== user routing: legitimate scoped direct stays =====
            var ir: Routing.Rule? = rr("ir", "direct", null, arrayOf("geoip:ir"), "", "")
            check("routing-geoip-ir-ok", (Routing.validate(ir))!!.isEmpty())
            var presets: MutableList<Routing.Rule?>? = ArrayList<Routing.Rule?>(Routing.presetIranDirectRules())
            (presets)!!.add(Routing.presetLanDirect())
            check("routing-presets-ok", (((Routing.validateAll(presets))!!.isEmpty() && (Routing.disableCatchAllUnion(presets) == 0)) && ((presets)!!.stream())!!.allMatch({ r -> (r)!!.enabled })))
            var dom: Routing.Rule? = rr("dom", "direct", arrayOf("domain:example.com"), null, "", "")
            check("routing-domain-ok", (Routing.validate(dom))!!.isEmpty())
            check("routing-split-ports-domain-scoped-ok", (Routing.validateAll(java.util.Arrays.asList(rr("d1", "direct", arrayOf("domain:example.com"), null, "1-32767", ""), rr("d2", "direct", arrayOf("domain:example.com"), null, "32768-65535", ""))))!!.isEmpty())
            check("routing-regexp-geoip-ir-ok", (Routing.validate(rr("rg", "direct", arrayOf("regexp:.*"), arrayOf("geoip:ir"), "", "")))!!.isEmpty())
            check("routing-regexp-port443-ok", (Routing.validate(rr("rp", "direct", arrayOf("regexp:.*"), null, "443", "")))!!.isEmpty())
            check("routing-geoip-all-port443-ok", (Routing.validate(rr("gp", "direct", null, arrayOf("geoip:all"), "443", "")))!!.isEmpty())
            check("routing-halves-domain-scoped-ok", ((Routing.validate(rr("hd", "direct", arrayOf("domain:example.com"), arrayOf("0.0.0.0/1", "128.0.0.0/1"), "", "tcp")))!!.isEmpty() && (Routing.validateAll(java.util.Arrays.asList(rr("hd1", "direct", arrayOf("domain:example.com"), arrayOf("0.0.0.0/1", "128.0.0.0/1"), "", "tcp"), rr("hd2", "direct", arrayOf("domain:example.com"), arrayOf("0.0.0.0/1", "128.0.0.0/1"), "", "udp"))))!!.isEmpty()))
            check("routing-one-half-ok", (Routing.validateAll(java.util.Arrays.asList(rr("oh", "direct", null, arrayOf("0.0.0.0/1"), "", ""))))!!.isEmpty())
            check("routing-halves-incomplete-port-ok", (Routing.validateAll(java.util.Arrays.asList(rr("i1", "direct", null, arrayOf("0.0.0.0/1"), "", ""), rr("i2", "direct", null, arrayOf("128.0.0.0/1"), "443", ""))))!!.isEmpty())
            check("routing-proxy-halves-network-ok", (Routing.validateAll(java.util.Arrays.asList(rr("p1", "proxy", null, arrayOf("0.0.0.0/1", "128.0.0.0/1"), "", "tcp"), rr("p2", "proxy", null, arrayOf("0.0.0.0/1", "128.0.0.0/1"), "", "udp"))))!!.isEmpty())
            check("routing-block-regexp-beside-scoped-ok", (Routing.validate(rr("bl", "block", arrayOf("regexp:.*", "domain:example.com"), null, "", "")))!!.isEmpty())
            // build-time guard: union rules never reach the core even
            // if each passed single-rule UI validation
            var vp: Profile? = Profile.parse(("vless://11111111-1111-1111-1111-111111111111@a.example:443" + "?security=tls#a"))
            var bo: XrayConfig.Options? = XrayConfig.Options()
            (bo)!!.customRules = ArrayList<Routing.Rule?>(java.util.Arrays.asList(rr("b1", "direct", null, arrayOf("0.0.0.0/1"), "", "tcp"), rr("b2", "direct", null, arrayOf("128.0.0.0/1"), "", "tcp"), rr("b3", "direct", null, arrayOf("0.0.0.0/1"), "", "udp"), rr("b4", "direct", null, arrayOf("128.0.0.0/1"), "", "udp")))
            var buildThrew: Boolean = false
            try {
                XrayConfig.build(vp, bo)
            } catch (e: IllegalArgumentException) {
                buildThrew = true
            }
            check("routing-build-guard-quarters", buildThrew)
            var bo2: XrayConfig.Options? = XrayConfig.Options()
            (bo2)!!.customRules = ArrayList<Routing.Rule?>(java.util.Arrays.asList(rr("ok", "direct", null, arrayOf("geoip:ir"), "", ""), rr("ok2", "direct", arrayOf("domain:example.com"), null, "", "")))
            check("routing-build-scoped-ok", (XrayConfig.build(vp, bo2))!!.contains("geoip:ir"))
            (System.out)!!.println((((("V242RoutingTest: " + passed) + " PASS, ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
