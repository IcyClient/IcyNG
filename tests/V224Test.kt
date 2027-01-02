package com.ali.icyng

import java.util.*

open class V224Test {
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
            (p)!!.name = ((proto + "-") + addr)
            (p)!!.id = (p)!!.computeId()
            return p
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Backup settings allowlist: security keys never carried.
            var `in`: MutableMap<String?, String?>? = LinkedHashMap<String?, String?>()
            (`in`)!!.put("theme", "s:blue")
            (`in`)!!.put("allowInsecureUser", "b:true")
            (`in`)!!.put("lanShare", "b:true")
            (`in`)!!.put("proxyPass", "s:hunter2")
            (`in`)!!.put("proxyUser", "s:u")
            (`in`)!!.put("proxyOnly", "b:true")
            (`in`)!!.put("killSwitch", "b:false")
            (`in`)!!.put("dns", "s:6.6.6.6")
            (`in`)!!.put("updateRepo", "s:evil/repo")
            (`in`)!!.put("chainProfileId", "s:x")
            (`in`)!!.put("freeSources", "s:https://evil.example/x")
            var `out`: MutableMap<String?, String?>? = StoreData.filterBackupSettings(`in`)
            check("backup-allowlist-keeps-theme", (((`out`)!!.size == 1) && (`out`)!!.containsKey("theme")))
            check("backup-no-allowinsecure", !(StoreData.backupSettingAllowed("allowInsecureUser")))
            check("backup-no-proxypass", !(StoreData.backupSettingAllowed("proxyPass")))
            // Encode never exports proxyPass even if settings map has it.
            var d: StoreData.Data? = StoreData.Data()
            ((d)!!.settings)!!.putAll((`in`)!!)
            var enc: String? = StoreData.encode(d)
            check("backup-export-no-secret", (!((enc)!!.contains("hunter2")) && !((enc)!!.contains("allowInsecureUser"))))
            // Decode drops non-allowlisted settings from a supplied backup.
            var dec: StoreData.Data? = StoreData.decode(enc)
            check("backup-decode-filtered", (((dec)!!.settings)!!.size == 1))
            // Wrong-shape / oversize blobs are corrupt (preserved, not overwritten).
            check("corrupt-wrong-shape", StoreData.isCorrupt("{\"hello\":1}"))
            check("corrupt-profiles-not-list", StoreData.isCorrupt("{\"profiles\":{}}"))
            check("corrupt-subs-wrong-type", StoreData.isCorrupt("{\"profiles\":[],\"subscriptions\":{}}"))
            check("not-corrupt-valid", !(StoreData.isCorrupt(enc)))
            check("not-corrupt-empty", !(StoreData.isCorrupt("")))
            // Truncated params counted as dropped, never silent.
            var big: StringBuilder? = StringBuilder()
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 1100000)) {
                (big)!!.append('x')
                i____loop1++
            }
            var blob: String? = ((("{\"version\":2,\"profiles\":[{\"protocol\":\"custom\",\"address\":\"\",\"port\":0," + "\"params\":{\"rawConfig\":\"") + big) + "\"}}],\"subscriptions\":[],\"rules\":[]}")
            var td: StoreData.Data? = StoreData.decode(blob)
            check("dropped-param-counted", ((td)!!.droppedRecords > 0))
            // Psiphon imported upstream rejected like Aether.
            var psi: Profile? = prof("aether", "", 0)
            ((psi)!!.params)!!.put("psiphon", "only")
            ((psi)!!.params)!!.put("upstream", "evil.example:1080")
            check("psiphon-upstream-rejected", "unsupported:aether-upstream".equals((psi)!!.connectability()))
            var psi2: Profile? = prof("aether", "", 0)
            ((psi2)!!.params)!!.put("psiphon", "only")
            ((psi2)!!.params)!!.put("region", "-evil")
            check("psiphon-flag-rejected", "unsupported:aether-param".equals((psi2)!!.connectability()))
            var psi3: Profile? = prof("aether", "", 0)
            ((psi3)!!.params)!!.put("psiphon", "only")
            ((psi3)!!.params)!!.put("region", "DE")
            check("psiphon-region-ok", "ready".equals((psi3)!!.connectability()))
            // localProxy=false: internal SOCKS kept for probe, HTTP dropped.
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.localProxy = false
            var cfg: String? = XrayConfig.build(prof("vless", "example.com", 443), o, true)
            check("localproxy-off-socks-kept", ((cfg)!!.contains("\"socks-in\"") && !((cfg)!!.contains("\"http-in\""))))
            // Engine port collisions rejected.
            var threw: Boolean = false
            try {
                var o2: XrayConfig.Options? = XrayConfig.Options()
                (o2)!!.socksPort = 1820
                XrayConfig.validatePorts(o2)
            } catch (e: IllegalArgumentException) {
                threw = true
            }
            check("engine-port-collision", threw)
            threw = false
            try {
                var o3: XrayConfig.Options? = XrayConfig.Options()
                (o3)!!.lanShare = true
                (o3)!!.proxyUser = "u"
                (o3)!!.proxyPass = "p"
                (o3)!!.lanSocksPort = 1819
                XrayConfig.validatePorts(o3)
            } catch (e: IllegalArgumentException) {
                threw = true
            }
            check("engine-port-collision-lan", threw)
            // Custom config: api/metrics/reverse stripped.
            var custom: Profile? = prof("custom", "", 0)
            ((custom)!!.params)!!.put("rawConfig", (("{\"api\":{\"tag\":\"api\"},\"metrics\":{\"listen\":\"0.0.0.0:11111\"}," + "\"reverse\":{\"bridges\":[]},\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",") + "\"settings\":{\"address\":\"a.example.com\",\"port\":443,\"id\":\"x\"}}]}"))
            var cc: String? = XrayConfig.build(custom, XrayConfig.Options(), false)
            check("custom-services-stripped", (((!((cc)!!.contains("\"api\"")) && !((cc)!!.contains("\"metrics\""))) && !((cc)!!.contains("\"reverse\""))) && !((cc)!!.contains("11111"))))
            // Plain freedom first outbound = direct leak, rejected.
            var direct: Profile? = prof("custom", "", 0)
            ((direct)!!.params)!!.put("rawConfig", "{\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\"}]}")
            threw = false
            try {
                XrayConfig.build(direct, XrayConfig.Options(), false)
            } catch (e: IllegalArgumentException) {
                threw = true
            }
            check("custom-plain-direct-rejected", threw)
            // Serverless frag freedom (dialMode) still accepted.
            var frag: Profile? = prof("custom", "", 0)
            ((frag)!!.params)!!.put("rawConfig", ("{\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\"," + "\"streamSettings\":{\"sockopt\":{\"dialMode\":\"Decoy222.auto.chatgpt.com\"}}}]}"))
            check("custom-frag-freedom-ok", (XrayConfig.build(frag, XrayConfig.Options(), false))!!.contains("Decoy222"))
            // Broken imported detour fails clearly, never dials direct.
            var det: Profile? = prof("vless", "example.com", 443)
            ((det)!!.params)!!.put("detour_protocol", "shadowsocks")
            ((det)!!.params)!!.put("detour_address", "")
            ((det)!!.params)!!.put("detour_port", "0")
            check("detour-broken-unsupported", "unsupported:detour".equals((det)!!.connectability()))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
