package com.ali.icyng

import java.util.*

open class V235Test {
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
            var links: Array<String?>? = arrayOf("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&sni=example.com#v", "trojan://secret@example.com:443?security=tls#t", "hysteria2://secret@example.com:443?sni=example.com#h", "ss://YWVzLTI1Ni1nY206c2VjcmV0@example.com:8388#s", "socks5://user:pass@example.com:1080#so")
            __loop1@ for (link in (links)!!) {
                var p: Profile? = Profile.parse(link)
                check(("parse-" + (p)!!.protocol), (p != null))
                var d: StoreData.Data? = StoreData.Data()
                ((d)!!.profiles)!!.add(p)
                var back: StoreData.Data? = StoreData.decode(StoreData.encode(d))
                check(("share-after-restart-" + (p)!!.protocol), (((((back)!!.profiles)!!.size == 1) && !(((((back)!!.profiles)!!.`get`(0))!!.rawLink)!!.isEmpty())) && !(((((back)!!.profiles)!!.`get`(0))!!.toLink())!!.isEmpty())))
                // second encode must not wipe the link
                var back2: StoreData.Data? = StoreData.decode(StoreData.encode(back))
                check(("share-second-restart-" + (p)!!.protocol), !(((((back2)!!.profiles)!!.`get`(0))!!.toLink())!!.isEmpty()))
            }
            // Manual/JSON profile with no rawLink synthesizes a link
            var m: Profile? = Profile()
            (m)!!.protocol = "vless"
            (m)!!.address = "example.com"
            (m)!!.port = 443
            (m)!!.credential = "11111111-1111-1111-1111-111111111111"
            (m)!!.name = "manual"
            ((m)!!.params)!!.put("security", "tls")
            ((m)!!.params)!!.put("sni", "example.com")
            (m)!!.refreshId()
            var syn: String? = (m)!!.toLink()
            check("manual-synthesize", (syn)!!.startsWith("vless://"))
            var re: Profile? = Profile.parse(syn)
            check("manual-synthesize-roundtrip", (((re != null) && "example.com".equals((re)!!.address)) && ((re)!!.port == 443)))
            // VMess synthesize roundtrip
            var vm: Profile? = Profile()
            (vm)!!.protocol = "vmess"
            (vm)!!.address = "example.com"
            (vm)!!.port = 443
            (vm)!!.credential = "11111111-1111-1111-1111-111111111111"
            (vm)!!.name = "vm"
            ((vm)!!.params)!!.put("security", "tls")
            ((vm)!!.params)!!.put("type", "ws")
            ((vm)!!.params)!!.put("path", "/ws")
            var vmr: Profile? = Profile.parse((vm)!!.toLink())
            check("vmess-synthesize-roundtrip", ((vmr != null) && "example.com".equals((vmr)!!.address)))
            // Pool cap 50
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.balancerStrategy = "leastPing"
            var main: Profile? = Profile.parse((links)!![0])
            (o)!!.pool = ArrayList<Profile?>()
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 200)) {
                var q: Profile? = Profile.parse(((((("vless://11111111-1111-1111-1111-1111111111" + java.lang.String.format("%02d", (i____loop2 % 100))) + "@example.com:") + ((443 + i____loop2))) + "?security=tls#x") + i____loop2))
                (q)!!.pingMs = (i____loop2).toLong()
                ((o)!!.pool)!!.add(q)
                i____loop2++
            }
            check("pool-capped-50", ((XrayConfig.effectivePool(main, o))!!.size <= 50))
            // Full-config import cap
            var js: StringBuilder? = StringBuilder("[")
            var i____loop3: Int = 0
            __loop3@ while ((i____loop3 < 2100)) {
                if ((i____loop3 > 0)) {
                    (js)!!.append(',')
                }
                (((js)!!.append("{\"inbounds\":[],\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\"}],\"remarks\":\"c"))!!.append(i____loop3))!!.append("\"}")
                i____loop3++
            }
            (js)!!.append("]")
            var rep: Profile.ImportReport? = Profile.parseJsonImportReport((js)!!.toString())
            check("full-config-capped", ((((rep)!!.profiles)!!.size == Profile.MAX_PARSE_PROFILES) && ((rep)!!.rejectedInvalid >= 100)))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
