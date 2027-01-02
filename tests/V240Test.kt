package com.ali.icyng

import java.util.*

open class V240Test {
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
            // fetch gate decision
            check("fetch-connecting-defers", "defer".equals(Updater.fetchDecision(true, 10808)))
            check("fetch-connected-socks", "socks".equals(Updater.fetchDecision(false, 10808)))
            check("fetch-idle-direct", "direct".equals(Updater.fetchDecision(false, 0)))
            // routing CIDR halves single rule
            var r: Routing.Rule? = Routing.Rule("a", "direct")
            ((r)!!.ips)!!.addAll((java.util.Arrays.asList("0.0.0.0/1", "128.0.0.0/1"))!!)
            check("routing-cidr-halves", (Routing.isCatchAll(r) && "catch-all-direct".equals(Routing.validate(r))))
            var r6: Routing.Rule? = Routing.Rule("b", "direct")
            ((r6)!!.ips)!!.addAll((java.util.Arrays.asList("::/1", "8000::/1"))!!)
            check("routing-cidr6-halves", Routing.isCatchAll(r6))
            var scoped: Routing.Rule? = Routing.Rule("c", "direct")
            ((scoped)!!.ips)!!.add("10.0.0.0/8")
            check("routing-cidr-scoped-ok", !(Routing.isCatchAll(scoped)))
            // across rules
            var h1: Routing.Rule? = Routing.Rule("h1", "direct")
            ((h1)!!.ips)!!.add("0.0.0.0/1")
            var h2: Routing.Rule? = Routing.Rule("h2", "direct")
            ((h2)!!.ips)!!.add("128.0.0.0/1")
            var halves: MutableList<Routing.Rule?>? = ArrayList<Routing.Rule?>(java.util.Arrays.asList(h1, h2))
            check("routing-cidr-union-rules", "catch-all-direct".equals(Routing.validateAll(halves)))
            check("routing-cidr-union-disabled", (((Routing.disableCatchAllUnion(halves) == 2) && !((h1)!!.enabled)) && !((h2)!!.enabled)))
            // universal regexp
            var rx: Routing.Rule? = Routing.Rule("rx", "direct")
            ((rx)!!.domains)!!.add("regexp:^.*\$")
            check("routing-regexp-universal", Routing.isCatchAll(rx))
            // localhost. private endpoint
            var p: Profile? = Profile.parse("aether://?protocol=masque&psiphon=only&dns=localhost.#x")
            check("psiphon-localhost-dot", ((p != null) && !((p)!!.isConnectable())))
            check("unsafe-dns-localhost-dot", XrayConfig.isUnsafeDnsHost("localhost."))
            // handshake_via private url
            var hs: Profile? = Profile.parse("aether://?protocol=masque&http3=1&psiphon=on&handshake_via=US%7Chttp%3A%2F%2F192.168.1.1%2F#x")
            check("handshake-via-private", ((hs == null) || !((hs)!!.isConnectable())))
            // subscription octal single label
            check("sub-octal-single", !("".equals(Subscription.validateUrl("https://01200000001/x"))))
            check("sub-public-ok", "".equals(Subscription.validateUrl("https://example.com/x")))
            // custom private dns/socks outbound + log/observatory strip + cert file
            var cfg: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            var obs: MutableList<Any?>? = ArrayList<Any?>()
            var proxy: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (proxy)!!.put("protocol", "vless")
            (proxy)!!.put("tag", "proxy")
            (obs)!!.add(proxy)
            var dns: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (dns)!!.put("protocol", "dns")
            (dns)!!.put("tag", "dns-out")
            var ds: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (ds)!!.put("address", "192.168.1.1")
            (ds)!!.put("port", 53)
            (dns)!!.put("settings", ds)
            (obs)!!.add(dns)
            (cfg)!!.put("outbounds", obs)
            var rejected: Boolean = false
            try {
                XrayConfig.rejectPrivateCustomOutbounds(cfg)
            } catch (e: IllegalArgumentException) {
                rejected = true
            }
            check("custom-private-dns-outbound", rejected)
            // finalMask shell
            var ob: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (ob)!!.put("protocol", "freedom")
            var ss: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            var fm: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            var shell: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (shell)!!.put("foo", "bar")
            (fm)!!.put("tcp", java.util.Arrays.asList(shell))
            (ss)!!.put("finalMask", fm)
            (ob)!!.put("streamSettings", ss)
            check("finalmask-shell-not-frag", !(XrayConfig.hasFragMech(ob)))
            var real: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (real)!!.put("type", "fragment")
            (fm)!!.put("tcp", java.util.Arrays.asList(real))
            check("finalmask-typed-frag", XrayConfig.hasFragMech(ob))
            // cert file strip
            var tls: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            var cert: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (cert)!!.put("certificateFile", "/x/mycert.crt")
            (cert)!!.put("keyFile", "/x/mycert.key")
            (cert)!!.put("usage", "encipherment")
            (tls)!!.put("certificates", ArrayList<Any?>(java.util.Arrays.asList(cert)))
            XrayConfig.stripVerifyCertificates(tls)
            check("cert-file-stripped", !((tls)!!.containsKey("certificates")))
            (System.out)!!.println((((("V240: " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
