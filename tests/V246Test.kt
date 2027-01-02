package com.ali.icyng

open class V246Test {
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
            // No overall cap: elapsed time alone never stops a live wait.
            check("nocap-deadline", (((!(Health.deadlineExceeded(999999999L, (0).toLong())) && !(Health.deadlineExceeded(999999999L, (-(1)).toLong()))) && Health.deadlineExceeded((30000).toLong(), (30000).toLong())) && !(Health.deadlineExceeded((29999).toLong(), (30000).toLong()))))
            check("nocap-verdict-slow-healthy", (Health.waitVerdict(false, true, (3600000).toLong(), (0).toLong()) == 0))
            check("nocap-verdict-cancel", (Health.waitVerdict(true, true, (0).toLong(), (0).toLong()) == 1))
            check("nocap-verdict-engine-dead", (Health.waitVerdict(false, false, (0).toLong(), (0).toLong()) == 1))
            check("bounded-trial-verdict", ((Health.waitVerdict(false, true, (25000).toLong(), (25000).toLong()) == 2) && (Health.waitVerdict(false, true, (24999).toLong(), (25000).toLong()) == 0)))
            // WARP identity: base "config" file counts (was missed).
            check("identity-files", (((((AetherEngine.isIdentityFile("config") && AetherEngine.isIdentityFile("config-secondary.toml")) && AetherEngine.isIdentityFile("aether.toml")) && !(AetherEngine.isIdentityFile("config.bak"))) && !(AetherEngine.isIdentityFile("keys-backup-1"))) && !(AetherEngine.isIdentityFile(null))))
            // Transport normalization: editor transport wins, spellings.
            var p: Profile? = Profile()
            ((p)!!.params)!!.put("transport", "h3")
            ((p)!!.params)!!.put("httpVersion", "h2")
            ((p)!!.params)!!.put("h2", "1")
            check("transport-editor-wins", "h3".equals(AetherEngine.transportOf(p)))
            var p2: Profile? = Profile()
            ((p2)!!.params)!!.put("transport", "http/3")
            check("transport-http-slash-3", "h3".equals(AetherEngine.transportOf(p2)))
            var p3: Profile? = Profile()
            ((p3)!!.params)!!.put("httpVersion", "http/2")
            check("transport-alias-h2", "h2".equals(AetherEngine.transportOf(p3)))
            var p4: Profile? = Profile()
            ((p4)!!.params)!!.put("h2", "1")
            check("transport-stale-bool", "h2".equals(AetherEngine.transportOf(p4)))
            var p5: Profile? = Profile()
            ((p5)!!.params)!!.put("transport", "h3")
            ((p5)!!.params)!!.put("h2", "1")
            check("transport-stale-bool-loses", "h3".equals(AetherEngine.transportOf(p5)))
            // buildArgs carries the normalized transport.
            var mp: Profile? = Profile()
            (mp)!!.protocol = "masque"
            ((mp)!!.params)!!.put("protocol", "masque")
            ((mp)!!.params)!!.put("transport", "http/3")
            ((mp)!!.params)!!.put("httpVersion", "h2")
            var args: MutableList<String?>? = AetherEngine.buildArgs(mp, "<native>", "<data>")
            check("buildargs-h3", ((args)!!.contains("--h3") && !((args)!!.contains("--h2"))))
            // Local proxy off: no HTTP inbound; SOCKS internal only.
            var sp: Profile? = Profile()
            (sp)!!.protocol = "vless"
            (sp)!!.address = "example.com"
            (sp)!!.port = 443
            (sp)!!.credential = "00000000-0000-4000-8000-000000000001"
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.localProxy = false
            (o)!!.loopbackUser = "icyng"
            (o)!!.loopbackPass = "eph"
            var cfg: String? = XrayConfig.build(sp, o, true)
            check("localproxy-off-no-http", (!((cfg)!!.contains("\"http-in\"")) && (cfg)!!.contains("\"socks-in\"")))
            (o)!!.localProxy = true
            var cfg2: String? = XrayConfig.build(sp, o, true)
            check("localproxy-on-http", (cfg2)!!.contains("\"http-in\""))
            check("nonpublic-ranges", ((((((((Routing.isPrivateIp("198.18.0.5") && Routing.isPrivateIp("224.0.0.1")) && Routing.isPrivateIp("240.0.0.9")) && Routing.isPrivateIp("192.0.0.8")) && Routing.isPrivateIp("ff02::1")) && Routing.isPrivateIp("100::1")) && Routing.isPrivateIp("2001::1")) && !(Routing.isPrivateIp("8.8.8.8"))) && !(Routing.isPrivateIp("2606:4700:4700::1111"))))
            (System.out)!!.println((((("V246: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
