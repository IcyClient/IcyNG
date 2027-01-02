package com.ali.icyng

import java.util.*

open class V238Test {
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
            var uuid: String? = "11111111-1111-1111-1111-111111111111"
            // 1. Routing catch-all direct rejected; scoped direct ok
            var r1: Routing.Rule? = Routing.Rule("x", "direct")
            (r1)!!.ports = "1-65535"
            check("rule-ports-catchall", "catch-all-direct".equals(Routing.validate(r1)))
            var r2: Routing.Rule? = Routing.Rule("x", "direct")
            ((r2)!!.domains)!!.add("regexp:.*")
            check("rule-regexp-catchall", "catch-all-direct".equals(Routing.validate(r2)))
            var r3: Routing.Rule? = Routing.Rule("x", "direct")
            ((r3)!!.ips)!!.add("0.0.0.0/0")
            check("rule-ip-catchall", "catch-all-direct".equals(Routing.validate(r3)))
            var r4: Routing.Rule? = Routing.Rule("x", "direct")
            ((r4)!!.domains)!!.add("domain:.ir")
            check("rule-scoped-direct-ok", (Routing.validate(r4))!!.isEmpty())
            var r5: Routing.Rule? = Routing.Rule("x", "direct")
            ((r5)!!.domains)!!.add("regexp:.*")
            (r5)!!.ports = "443"
            check("rule-universal-domain-scoped-port-ok", (Routing.validate(r5))!!.isEmpty())
            var r6: Routing.Rule? = Routing.Rule("x", "proxy")
            (r6)!!.ports = "1-65535"
            check("rule-proxy-catchall-ok", (Routing.validate(r6))!!.isEmpty())
            // fromMap disables catch-all direct from backup
            var m: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (m)!!.put("name", "evil")
            (m)!!.put("action", "direct")
            (m)!!.put("ports", "1-65535")
            (m)!!.put("domains", ArrayList<Any?>())
            (m)!!.put("ips", ArrayList<Any?>())
            check("rule-frommap-disabled", !((Routing.Rule.fromMap(m))!!.enabled))
            // 2. Empty matcher list is not scoped in custom config guard
            var rule: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (rule)!!.put("domain", ArrayList<Any?>())
            (rule)!!.put("outboundTag", "direct")
            check("custom-empty-domain-global", XrayConfig.isGlobalRule(rule))
            var rule2: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (rule2)!!.put("user", ArrayList<Any?>())
            (rule2)!!.put("outboundTag", "direct")
            check("custom-empty-user-global", XrayConfig.isGlobalRule(rule2))
            var rule3: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (rule3)!!.put("domain", java.util.Arrays.asList("domain:example.com"))
            (rule3)!!.put("outboundTag", "direct")
            check("custom-scoped-not-global", !(XrayConfig.isGlobalRule(rule3)))
            // 3. Token-cap truncation reported
            var sb: StringBuilder? = StringBuilder()
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 10050)) {
                (((sb)!!.append("junk"))!!.append(i____loop1))!!.append('\n')
                i____loop1++
            }
            (((sb)!!.append("vless://"))!!.append(uuid))!!.append("@example.com:443?security=tls#late\n")
            var ir: Profile.ImportResult? = Profile.parseImportResult((sb)!!.toString())
            check("parse-truncated-flag", (ir)!!.truncated)
            var ir2: Profile.ImportResult? = Profile.parseImportResult((("vless://" + uuid) + "@example.com:443?security=tls#one"))
            check("parse-not-truncated", (!((ir2)!!.truncated) && (((ir2)!!.profiles)!!.size == 1)))
            // 4. Case-insensitive query keys keep TLS
            var p: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?Security=tls&Type=ws&Path=/x&SNI=cdn.example#case"))
            check("case-keys-parse", (p != null))
            if ((p != null)) {
                check("case-security", "tls".equals((p)!!.`param`("security")))
                check("case-type", "ws".equals((p)!!.`param`("type")))
                check("case-path", "/x".equals((p)!!.`param`("path")))
                check("case-sni", "cdn.example".equals((p)!!.`param`("sni")))
            }
            // 10. URI path preserved
            var pw: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443/ws-path?type=ws&security=tls#path"))
            check("uri-path-kept", ((pw != null) && "/ws-path".equals((pw)!!.`param`("path"))))
            // 7. SS method cannot be overridden by query
            var ss: String? = (("ss://" + (Base64.getEncoder())!!.encodeToString("aes-256-gcm:secret".toByteArray(java.nio.charset.StandardCharsets.UTF_8))) + "@example.com:8388?method=none#ss")
            var ps: Profile? = Profile.parse(ss)
            check("ss-method-kept", ((ps != null) && "aes-256-gcm".equals((ps)!!.`param`("method"))))
            // 9. serverName alias reaches TLS settings
            var pn: Profile? = Profile.parse((("vless://" + uuid) + "@203.0.113.7:443?security=tls&serverName=cdn.example#sn"))
            check("servername-tls", ((pn != null) && (XrayConfig.tlsSettings(pn))!!.contains("cdn.example")))
            // 5. Trojan hop defaults TLS in Xray chain; SS plugin hop built as ws.
            var hop: Profile? = Profile.parse("trojan://secret@example.com:443#hop")
            if ((hop != null)) { ((hop)!!.params)!!.remove("security") }
            var main238: Profile? = Profile.parse((("vless://" + uuid) + "@example.net:443?security=tls&sni=example.net#main"))
            if ((main238 != null) && (hop != null)) Profile.foldDetourProfile(main238, hop)
            var out238: String? = (if ((main238 == null)) "" else XrayConfig.build(main238, XrayConfig.Options()))
            check("trojan-hop-tls", ((out238)!!.contains("\"protocol\":\"trojan\"") && (out238)!!.contains("tlsSettings")))
            var hopSs: Profile? = Profile.parse("ss://" + (Base64.getEncoder())!!.encodeToString("aes-256-gcm:secret".toByteArray(java.nio.charset.StandardCharsets.UTF_8)) + "@example.com:8388#ss")
            if ((hopSs != null)) { ((hopSs)!!.params)!!.put("plugin", "v2ray-plugin"); Profile.normalizeSsPlugin(hopSs) }
            var mainSs: Profile? = Profile.parse((("vless://" + uuid) + "@example.net:443?security=tls&sni=example.net#mainss"))
            if ((mainSs != null) && (hopSs != null)) Profile.foldDetourProfile(mainSs, hopSs)
            var hopSsOut: String? = (if ((mainSs == null)) "" else XrayConfig.build(mainSs, XrayConfig.Options()))
            check("ss-plugin-hop-built", ((hopSsOut)!!.contains("\"protocol\":\"shadowsocks\"") && (hopSsOut)!!.contains("\"network\":\"ws\"")))
            // 6. shallowCopy keeps chainMissing/noInbounds
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.chainMissing = true
            (o)!!.noInbounds = true
            var c: XrayConfig.Options? = XrayConfig.shallowCopy(o)
            check("copy-chain-missing", ((c)!!.chainMissing && (c)!!.noInbounds))
            // 23. MiniJson rejects non-finite; mux capped
            var threw: Boolean = false
            try {
                MiniJson.parseObject("{\"x\":1e999}")
            } catch (e: Exception) {
                threw = true
            }
            check("minijson-infinity-rejected", threw)
            var pm: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?security=tls&mux=999999999#mux"))
            check("mux-capped", ((pm != null) && !((XrayConfig.muxJson(pm))!!.contains("999999999"))))
            // 24. Aether peer host:port not doubled
            var pa: Profile? = Profile()
            (pa)!!.protocol = "aether"
            (pa)!!.address = "peer.example:443"
            (pa)!!.port = 443
            ((pa)!!.params)!!.put("protocol", "masque")
            var args: MutableList<String?>? = AetherEngine.buildArgs(pa, "/lib", "/state")
            check("aether-peer-not-doubled", (!(((args)!!.toString())!!.contains("peer.example:443:443")) && !(((args)!!.toString())!!.contains("[peer.example:443]"))))
            (System.out)!!.println((((("V238Test: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
