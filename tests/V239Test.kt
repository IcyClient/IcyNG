package com.ali.icyng

import java.util.*

open class V239Test {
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
        internal @JvmStatic fun rule(port: String?, tag: String?): MutableMap<String?, Any?>? {
            var r: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (r)!!.put("type", "field")
            if ((port != null)) {
                (r)!!.put("port", port)
            }
            (r)!!.put("outboundTag", tag)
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
        @JvmStatic fun main(a: Array<String?>?) {
            var uuid: String? = "11111111-1111-1111-1111-111111111111"
            // 1 split port union custom
            check("custom-split-ports", customRejected(java.util.Arrays.asList(rule("1-52,54-32767", "direct"), rule("32768-65535", "direct")), null))
            check("custom-scoped-ports-ok", !(customRejected(java.util.Arrays.asList(rule("443", "direct")), null)))
            // balancer CIDR union
            var bal: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (bal)!!.put("tag", "bal")
            (bal)!!.put("selector", java.util.Arrays.asList("direct"))
            var r1: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (r1)!!.put("ip", java.util.Arrays.asList("0.0.0.0/1"))
            (r1)!!.put("balancerTag", "bal")
            var r2: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (r2)!!.put("ip", java.util.Arrays.asList("128.0.0.0/1"))
            (r2)!!.put("balancerTag", "bal")
            check("custom-balancer-cidr-union", customRejected(java.util.Arrays.asList(r1, r2), java.util.Arrays.asList(bal)))
            // routing rules union
            var d1: Routing.Rule? = Routing.Rule("a", "direct")
            (d1)!!.ports = "1-32767"
            var d2: Routing.Rule? = Routing.Rule("b", "direct")
            (d2)!!.ports = "32768-65535"
            check("routing-split-union", "catch-all-direct".equals(Routing.validateAll(java.util.Arrays.asList(d1, d2))))
            var d3: Routing.Rule? = Routing.Rule("c", "direct")
            (d3)!!.ports = "443"
            check("routing-scoped-ok", (Routing.validateAll(java.util.Arrays.asList(d3)))!!.isEmpty())
            var union: MutableList<Routing.Rule?>? = ArrayList<Routing.Rule?>(java.util.Arrays.asList(d1, d2, d3))
            check("routing-union-disabled", (((Routing.disableCatchAllUnion(union) == 3) && !((d1)!!.enabled)) && !((d2)!!.enabled)))
            // 2 private dns/cdn
            var psi: Profile? = Profile.parse("aether://?protocol=masque&psiphon=only&dns=192.168.1.1#x")
            check("psiphon-private-dns", ((psi != null) && !((psi)!!.isConnectable())))
            var psi2: Profile? = Profile.parse("aether://?protocol=masque&psiphon=only&cdnIps=8.8.8.8,127.0.0.1#x")
            check("psiphon-private-cdn", ((psi2 != null) && !((psi2)!!.isConnectable())))
            var ae: Profile? = Profile.parse("aether://?protocol=masque&psiphon=chain&cdnIps=192.168.1.1#x")
            check("aether-private-cdn", ((ae != null) && !((ae)!!.isConnectable())))
            var ae2: Profile? = Profile.parse("aether://?protocol=masque&api-address=192.168.1.1#x")
            check("aether-private-api-address", ((ae2 != null) && !((ae2)!!.isConnectable())))
            var ae3: Profile? = Profile.parse("aether://?protocol=masque&dns=8.8.8.8#x")
            check("aether-public-dns-ok", (((ae3 == null) || (ae3)!!.isConnectable()) || !("unsupported:aether-endpoint".equals((ae3)!!.connectability()))))
            // 3 embedded IPv6
            check("ipv6-compatible-private", Routing.isPrivateIp("::192.168.1.1"))
            check("ipv6-translated-private", Routing.isPrivateIp("::ffff:0:192.168.1.1"))
            check("nat64-private", Routing.isPrivateIp("64:ff9b::192.168.1.1"))
            check("nat64-local-private", Routing.isPrivateIp("64:ff9b:1::8.8.8.8"))
            check("6to4-private", Routing.isPrivateIp("2002:c0a8:101::"))
            check("nat64-public-ok", !(Routing.isPrivateIp("64:ff9b::8.8.8.8")))
            check("6to4-public-ok", !(Routing.isPrivateIp("2002:808:808::")))
            // 6 detour tuic hop under xray main
            var main: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?security=tls#m"))
            ((main)!!.params)!!.put("detour_protocol", "tuic")
            ((main)!!.params)!!.put("detour_address", "hop.example")
            ((main)!!.params)!!.put("detour_port", "443")
            ((main)!!.params)!!.put("detour_credential", uuid)
            ((main)!!.params)!!.put("detour_param_password", "synthetic")
            (main)!!.refreshId()
            check("detour-tuic-unsupported", "unsupported:detour".equals((main)!!.connectability()))
            // Removed-protocol hop under Xray main also unsupported.
            var main2: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?security=tls#m2"))
            ((main2)!!.params)!!.put("detour_protocol", "anytls")
            ((main2)!!.params)!!.put("detour_address", "hop.example")
            ((main2)!!.params)!!.put("detour_port", "443")
            ((main2)!!.params)!!.put("detour_credential", "synthetic")
            (main2)!!.refreshId()
            check("detour-anytls-unsupported", "unsupported:detour".equals((main2)!!.connectability()))
            // pin decorative exception enrolled aether-masque
            var pin: String? = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            var am: Profile? = Profile.parse((("aether://example.com:443?protocol=masque&privateKey=syntheticpriv&publicKey=syntheticpub&address=172.16.0.2/32&pinSHA256=" + pin) + "#x"))
            check("aether-masque-pin-applied", ((am != null) && !((am)!!.pinDecorative())))
            var am2: Profile? = Profile.parse((("aether://?protocol=masque&pinSHA256=" + pin) + "#x"))
            check("aether-pin-decorative", ((am2 != null) && (am2)!!.pinDecorative()))
            // masque manual pin field visible
            check("masque-pin-field", (ManualProfile.visibleFields("masque", "", ""))!!.contains("certFingerprint"))
            // stale rawLink regenerated at decode
            var m: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (m)!!.put("link", (("vless://" + uuid) + "@old.example:443?security=tls#x"))
            (m)!!.put("protocol", "vless")
            (m)!!.put("address", "new.example")
            (m)!!.put("port", 443L)
            (m)!!.put("credential", "22222222-2222-2222-2222-222222222222")
            var params: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (params)!!.put("security", "tls")
            (m)!!.put("params", params)
            var dec: Profile? = StoreData.profileFromMap(m)
            check("stale-rawlink-regenerated", (((dec != null) && ((dec)!!.rawLink)!!.contains("new.example")) && !(((dec)!!.rawLink)!!.contains("old.example"))))
            // legacy collision ambiguous: selected stays legacy (missing)
            // via decode of two colliding profiles
            var pa: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?security=tls&a=x%7Cb%3Dy#one"))
            var pb: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?security=tls&a=x&b=y#two"))
            check("legacy-collision-setup", ((((pa != null) && (pb != null)) && ((pa)!!.computeLegacyId())!!.equals((pb)!!.computeLegacyId())) && !(((pa)!!.id)!!.equals((pb)!!.id))))
            (System.out)!!.println((((("V239Test: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
