package com.ali.icyng

import java.util.*

open class V225Test {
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
            // LAN share without credentials: socks-hop path must refuse too.
            var threw: Boolean = false
            try {
                var o: XrayConfig.Options? = XrayConfig.Options()
                (o)!!.lanShare = true
                XrayConfig.buildSocksHop(1819, o)
            } catch (e: IllegalArgumentException) {
                threw = true
            }
            check("lan-hop-noauth-rejected", threw)
            // With credentials it builds and LAN inbound is authenticated.
            var o2: XrayConfig.Options? = XrayConfig.Options()
            (o2)!!.lanShare = true
            (o2)!!.proxyUser = "u"
            (o2)!!.proxyPass = "p"
            (o2)!!.engineSocksUser = "icyng"
            (o2)!!.engineSocksPass = "testpass123456"
            var hop: String? = XrayConfig.buildSocksHop(1819, o2)
            check("lan-hop-auth-ok", (hop)!!.contains("0.0.0.0"))
            // Duplicate conflicting params gate connectability.
            var dup: Profile? = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&security=none#x")
            check("dup-param-rejected", ((dup != null) && "unsupported:duplicate-param".equals((dup)!!.connectability())))
            // type=http not ready-then-throw.
            var httpT: Profile? = prof("vmess", "example.com", 443)
            (httpT)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((httpT)!!.params)!!.put("type", "http")
            check("transport-http-is-h2", ((httpT)!!.isConnectable())) // vc32900 th: type=http is h2
            // splithttp normalized to xhttp and builds.
            var split: Profile? = prof("vless", "example.com", 443)
            (split)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((split)!!.params)!!.put("type", "splithttp")
            ((split)!!.params)!!.put("security", "tls")
            check("splithttp-ready", "ready".equals((split)!!.connectability()))
            check("splithttp-builds-xhttp", (XrayConfig.build(split, XrayConfig.Options()))!!.contains("xhttpSettings"))
            // Reality without pbk rejected.
            var real: Profile? = prof("vless", "example.com", 443)
            (real)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((real)!!.params)!!.put("security", "reality")
            check("reality-pbk-required", "unsupported:reality-pbk-required".equals((real)!!.connectability()))
            // KCP seed/header carried.
            var kcp: Profile? = prof("vmess", "example.com", 443)
            (kcp)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((kcp)!!.params)!!.put("type", "kcp")
            ((kcp)!!.params)!!.put("seed", "seed123")
            ((kcp)!!.params)!!.put("headerType", "srtp")
            var kcfg: String? = XrayConfig.build(kcp, XrayConfig.Options())
            check("kcp-seed-header", ((kcfg)!!.contains("seed123") && (kcfg)!!.contains("srtp")))
            // WG extra peer emitted.
            var wg: Profile? = prof("wireguard", "example.com", 51820)
            (wg)!!.credential = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            ((wg)!!.params)!!.put("publicKey", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")
            ((wg)!!.params)!!.put("wg_peer2_publicKey", "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=")
            ((wg)!!.params)!!.put("wg_peer2_endpoint", "peer2.example.com:51820")
            ((wg)!!.params)!!.put("wg_peer2_allowedIPs", "10.9.0.0/24")
            var wcfg: String? = XrayConfig.build(wg, XrayConfig.Options())
            check("wg-peer2-emitted", ((wcfg)!!.contains("peer2.example.com:51820") && (wcfg)!!.contains("10.9.0.0/24")))
            // Detour to wireguard: explicit unsupported, never direct.
            var tuic: Profile? = prof("vless", "example.com", 443)
            (tuic)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((tuic)!!.params)!!.put("security", "tls")
            ((tuic)!!.params)!!.put("detour_protocol", "wireguard")
            ((tuic)!!.params)!!.put("detour_address", "hop.example.com")
            ((tuic)!!.params)!!.put("detour_port", "51820")
            check("detour-wg-unsupported", "unsupported:detour".equals((tuic)!!.connectability()))
            // Detour ws transport + reality + pin carried.
            var hopP: Profile? = prof("vless", "hop.example.com", 443)
            (hopP)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((hopP)!!.params)!!.put("type", "ws")
            ((hopP)!!.params)!!.put("path", "/ws")
            ((hopP)!!.params)!!.put("host", "cdn.example.com")
            ((hopP)!!.params)!!.put("security", "reality")
            ((hopP)!!.params)!!.put("pbk", "PUBKEY")
            ((hopP)!!.params)!!.put("sid", "abcd")
            ((hopP)!!.params)!!.put("pinSHA256", "a".repeat(64))
            var detImp: MutableList<Profile?>? = Profile.parseImport("{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"main\",\"server\":\"example.com\",\"server_port\":443,\"uuid\":\"11111111-1111-1111-1111-111111111111\",\"detour\":\"hop\",\"tls\":{\"enabled\":true,\"server_name\":\"example.com\"}},{\"type\":\"vless\",\"tag\":\"hop\",\"server\":\"hop.example.com\",\"server_port\":443,\"uuid\":\"11111111-1111-1111-1111-111111111111\",\"transport\":{\"type\":\"ws\",\"path\":\"/ws\",\"headers\":{\"Host\":\"cdn.example.com\"}},\"tls\":{\"enabled\":true,\"server_name\":\"hop.example.com\",\"reality\":{\"enabled\":true,\"public_key\":\"PUBKEY\",\"short_id\":\"abcd\"},\"certificate_public_key_sha256\":[\"" + "a".repeat(64) + "\"]}}]}")
            var detJson: String? = (if ((detImp)!!.isEmpty()) "" else XrayConfig.build((detImp)!!.`get`(0), XrayConfig.Options()))
            check("typed-detour-rejected", (detImp)!!.isEmpty() && (detJson)!!.isEmpty())
            // Hex pinSHA256 is a DER cert pin, not an SPKI pin: it
            // must never be re-encoded as certificate_public_key_sha256
            // (cert/SPKI conflation fix v2.44B).
            check("typed-detour-no-pin-leak", !((detJson)!!.contains("certificate_public_key_sha256")))
            // Aether aliases reach engine args.
            var ae: Profile? = prof("aether", "", 0)
            ((ae)!!.params)!!.put("protocol", "masque")
            ((ae)!!.params)!!.put("ipVersion", "v4")
            ((ae)!!.params)!!.put("scanMode", "thorough")
            var args: String? = java.lang.String.join(" ", AetherEngine.buildArgs(ae, "/n", "/s"))
            check("aether-alias-ip", (args)!!.contains("--ip v4"))
            check("aether-alias-scan-gate", !((args)!!.contains("--scan")))
            (ae)!!.manualScan = true
            check("aether-alias-scan-manual", (java.lang.String.join(" ", AetherEngine.buildArgs(ae, "/n", "/s")))!!.contains("--scan thorough"))
            var aeDash: Profile? = prof("aether", "", 0)
            ((aeDash)!!.params)!!.put("ipVersion", "-evil")
            check("aether-alias-dash-rejected", "unsupported:aether-param".equals((aeDash)!!.connectability()))
            // Free merge round-robin: second source not starved by cap.
            var fresh: MutableList<Profile?>? = ArrayList<Profile?>()
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 500)) {
                var p: Profile? = prof("vless", (("a" + i____loop1) + ".example.com"), 443)
                (p)!!.credential = "11111111-1111-1111-1111-111111111111"
                (p)!!.subscription = "srcA"
                (p)!!.id = (p)!!.computeId()
                (fresh)!!.add(p)
                i____loop1++
            }
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 10)) {
                var p: Profile? = prof("vless", (("b" + i____loop2) + ".example.com"), 443)
                (p)!!.credential = "22222222-2222-2222-2222-222222222222"
                (p)!!.subscription = "srcB"
                (p)!!.id = (p)!!.computeId()
                (fresh)!!.add(p)
                i____loop2++
            }
            var merged: MutableList<Profile?>? = FreeConfigs.mergeCache(ArrayList<Profile?>(), fresh)
            var bCount: Long = (((merged)!!.stream())!!.filter({ p -> "srcB".equals((p)!!.subscription) }))!!.count()
            check("free-merge-roundrobin", (((merged)!!.size == 500) && (bCount == (10).toLong())))
            // Backup section presence flags.
            var only: StoreData.Data? = StoreData.decode("{\"version\":2,\"profiles\":[],\"settings\":{\"theme\":\"s:blue\"}}")
            check("backup-presence-absent", ((!((only)!!.hasRules) && !((only)!!.hasPerApp)) && !((only)!!.hasFree)))
            var full: StoreData.Data? = StoreData.decode(StoreData.encode(StoreData.Data()))
            check("backup-presence-full", (((full)!!.hasRules && (full)!!.hasPerApp) && (full)!!.hasFree))
            (System.out)!!.println((((("V225: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
