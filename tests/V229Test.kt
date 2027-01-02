package com.ali.icyng

import java.util.*

open class V229Test {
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
        internal @JvmStatic fun custom(raw: String?): Profile? {
            var c: Profile? = prof("custom", "", 0)
            ((c)!!.params)!!.put("rawConfig", raw)
            return c
        }
        internal @JvmStatic fun throwsBuild(c: Profile?): Boolean {
            try {
                XrayConfig.build(c, XrayConfig.Options())
                return false
            } catch (e: IllegalArgumentException) {
                return true
            }
        }
        @JvmStatic fun main(a: Array<String?>?) {
            var base: String? = "\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}]"
            check("dns-port-spaces-rejected", throwsBuild(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"port\":\"443, 53\",\"outboundTag\":\"direct\"}]}}"))))
            check("dns-port-range-rejected", throwsBuild(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"port\":\"50-60\",\"outboundTag\":\"direct\"}]}}"))))
            check("dns-port-5353-kept", !(throwsBuild(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"domain\":[\"geosite:ir\"],\"port\":\"5353\",\"outboundTag\":\"direct\"}]}}")))))
            check("empty-dialmode-freedom-rejected", throwsBuild(custom("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\",\"streamSettings\":{\"sockopt\":{\"dialMode\":\"\"}}}]}")))
            check("real-dialmode-kept", !(throwsBuild(custom("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\",\"streamSettings\":{\"sockopt\":{\"dialMode\":\"oob.1\"}}}]}"))))
            check("split-cidr-rejected", throwsBuild(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"ip\":[\"0.0.0.0/1\",\"128.0.0.0/1\"],\"outboundTag\":\"direct\"}]}}"))))
            check("regexp-global-rejected", throwsBuild(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"domain\":[\"regexp:^.*\$\"],\"outboundTag\":\"direct\"}]}}"))))
            // invalid pin keeps consent
            var c: Profile? = custom("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{},\"streamSettings\":{\"tlsSettings\":{\"allowInsecure\":true,\"pinnedPeerCertSha256\":\"x\"}}}]}")
            ((c)!!.params)!!.put("user_allow_insecure", "1")
            check("invalid-pin-insecure-removed", throwsBuild(c))
            // string port no duplicate socks
            var sp: String? = XrayConfig.build(custom((("{" + base) + ",\"inbounds\":[{\"tag\":\"mixed-in\",\"protocol\":\"mixed\",\"port\":\"10808\"}]}")), XrayConfig.Options())
            check("string-port-no-dup-socks", ((sp)!!.contains("mixed-in") && !((sp)!!.contains("\"tag\":\"socks-in\""))))
            // inboundTag string extended
            var it: String? = XrayConfig.build(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"inboundTag\":\"mixed-in\",\"domain\":[\"geosite:ir\"],\"outboundTag\":\"direct\"}]}}")), XrayConfig.Options())
            check("inboundtag-string-extended", ((it)!!.contains("tun-in") && (it)!!.contains("socks-in")))
            // empty dns servers injected
            var dns: String? = XrayConfig.build(custom((("{" + base) + ",\"dns\":{\"servers\":[]}}")), XrayConfig.Options())
            check("empty-dns-injected", ((dns)!!.contains("\"dns\"") && !((dns)!!.contains("\"servers\":[]"))))
            // probe consent explicit (pinned main, insecure chain)
            var main: Profile? = prof("vless", "example.com", 443)
            (main)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((main)!!.params)!!.put("security", "tls")
            ((main)!!.params)!!.put("pinSHA256", "a".repeat(64))
            var chain: Profile? = prof("trojan", "hop.example", 443)
            (chain)!!.credential = "pass"
            ((chain)!!.params)!!.put("security", "tls")
            ((chain)!!.params)!!.put("allowInsecure", "1")
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.chainProfile = chain
            var probeConsent: String? = XrayConfig.buildProbe(main, o, true)
            check("probe-chain-consent-explicit",
                !((probeConsent)!!.contains("user_allow_insecure")))
            var probe2: String? = XrayConfig.buildProbe(main, o, false)
            check("probe-chain-no-consent", !((probe2)!!.contains("allowInsecure")))
            // Aether psiphon-only ip, fragment h3, endpoint
            var psi: Profile? = prof("aether", "", 0)
            ((psi)!!.params)!!.put("protocol", "masque")
            ((psi)!!.params)!!.put("psiphon", "only")
            ((psi)!!.params)!!.put("ipVersion", "v6")
            ((psi)!!.params)!!.put("dns", "1.1.1.1")
            var args: MutableList<String?>? = AetherEngine.buildArgs(psi, "/tmp/lib", "/tmp/state")
            check("psiphon-only-ip", ((args)!!.contains("--ip") && (args)!!.contains("v6")))
            check("psiphon-only-dns", (args)!!.contains("--dns"))
            var ae: Profile? = prof("aether", "example.com", 443)
            ((ae)!!.params)!!.put("protocol", "masque")
            ((ae)!!.params)!!.put("httpVersion", "h3")
            ((ae)!!.params)!!.put("fragment", "1")
            var aa: MutableList<String?>? = AetherEngine.buildArgs(ae, "/tmp/lib", "/tmp/state")
            check("fragment-never-h3", ((aa)!!.contains("--h3") && !((aa)!!.contains("--fragment"))))
            check("endpoint-oversized-port-rejected", (AetherEngine.parseEndpointLog("selected MASQUE gateway 1.2.3.4:123456"))!!.isEmpty())
            check("endpoint-ok", (AetherEngine.parseEndpointLog("selected MASQUE gateway 1.2.3.4:8443"))!!.equals("1.2.3.4:8443"))
            // batch3: zone-scoped/link-local endpoints are never a
            // public gateway; a public IPv6 endpoint still parses.
            check("endpoint-ipv6-zone", ((AetherEngine.parseEndpointLog("selected MASQUE gateway [fe80::1%eth0]:8443"))!!.isEmpty() && (AetherEngine.parseEndpointLog("selected MASQUE gateway [2606:4700:4700::1111]:8443"))!!.contains("8443")))
            // Health stats + url
            var st: LongArray? = Health.sumProxyStats("proxy,downlink,10;api,downlink,100;dns,downlink,50;proxy,uplink,5")
            check("stats-ignores-api-dns", (((st)!![1] == (10).toLong()) && ((st)!![0] == (5).toLong())))
            check("realdelay-userinfo-rejected", (Health.realDelayUrl("https://example.com@evil.example/x"))!!.equals(Health.REAL_DELAY_URL_DEFAULT))
            // Subscription
            var sub: Subscription? = Subscription()
            (sub)!!.totalBytes = ((java.lang.Long.MAX_VALUE / 2)).toLong()
            (sub)!!.uploadBytes = ((java.lang.Long.MAX_VALUE / 4)).toLong()
            (sub)!!.downloadBytes = (0).toLong()
            check("quota-no-overflow", ((sub)!!.quotaPercent() == 50))
            (sub)!!.expireAtSec = (1000).toLong()
            check("daysleft-expired-negative", (((sub)!!.daysLeft((1001).toLong()) < (0).toLong()) && !((sub)!!.isExpiringSoon((1001).toLong()))))
            // merge manual preserved
            var ms: Subscription? = Subscription()
            (ms)!!.url = "https://example.com/sub"
            (ms)!!.id = Subscription.idForUrl((ms)!!.url)
            var old: Profile? = prof("vless", "a.example", 443)
            (old)!!.credential = "11111111-1111-1111-1111-111111111111"
            (old)!!.manual = true
            (old)!!.subscriptionId = (ms)!!.id
            (old)!!.subscription = (ms)!!.url
            (old)!!.id = (old)!!.computeId()
            var fresh: Profile? = (old)!!.copy()
            (fresh)!!.manual = false
            var mr: Subscription.MergeResult? = Subscription.merge(java.util.Arrays.asList(old), ms, java.util.Arrays.asList(fresh), "")
            check("merge-keeps-manual", ((((mr)!!.profiles)!!.size == 1) && (((mr)!!.profiles)!!.`get`(0))!!.manual))
            // Free
            check("free-csv-trim", ((FreeConfigs.enabledSources("patterniha, barryfar"))!!.size == 2))
            check("free-unknown-label", (FreeConfigs.sourceNameForLabel("free:unknownX"))!!.equals("free:unknownX"))
            // BOM import
            check("import-bom-link", ((Profile.parseImport("﻿vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#x"))!!.size == 1))
            check("import-bom-json", (((Profile.parseJsonImportReport("\uFEFF{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"example.com\",\"port\":443,\"id\":\"11111111-1111-1111-1111-111111111111\"}}]}"))!!.profiles)!!.size == 1))
            // StoreData dropped non-map
            var d: StoreData.Data? = StoreData.decode("{\"version\":2,\"profiles\":[123],\"freeProfiles\":[\"x\"]}")
            check("storedata-nonmap-dropped", ((d)!!.droppedRecords >= 2))
            check("storedata-nonmap-corrupt", StoreData.isCorrupt("{\"version\":2,\"profiles\":[123]}"))
            // Theme light contrast
            var ok: Boolean = true
            __loop1@ for (id in (Theme.IDS)!!) {
                var pal: Theme.Palette? = Theme.palette(id, false)
                if ((Theme.contrast((pal)!!.teal, (pal)!!.surface2) < 4.5)) {
                    ok = false
                }
                if ((Theme.contrast((pal)!!.primaryLight, (pal)!!.surface2) < 4.5)) {
                    ok = false
                }
            }
            check("theme-light-contrast", ok)
            // Backup password codepoints: 5 emoji = 5 codepoints <10 must fail; 10 emoji ok length-wise (encrypt succeeds)
            var threw: Boolean = false
            try {
                Backup.encrypt("😀😀😀😀😀", "x", (0).toLong())
            } catch (e: IllegalArgumentException) {
                threw = true
            }
            check("backup-emoji-short-rejected", threw)
            check("backup-emoji-10-ok", ((Backup.encrypt("😀".repeat(10), "hello", (0).toLong()))!!.length > 10))
            // QR inverted
            try {
                var w: com.google.zxing.qrcode.QRCodeWriter? = com.google.zxing.qrcode.QRCodeWriter()
                var m: com.google.zxing.common.BitMatrix? = (w)!!.encode("vless://test", com.google.zxing.BarcodeFormat.QR_CODE, 200, 200)
                var px: IntArray? = IntArray((200 * 200))
                var y____loop2: Int = 0
                __loop2@ while ((y____loop2 < 200)) {
                    var x____loop3: Int = 0
                    __loop3@ while ((x____loop3 < 200)) {
                        (px)!![((y____loop2 * 200) + x____loop3)] = (if ((m)!!.`get`(x____loop3, y____loop2)) (0xFFFFFFFF).toInt() else (0xFF000000).toInt())
                        x____loop3++
                    }
                    y____loop2++
                }
                check("qr-inverted-decodes", (QrDecode.decodePixels(px, 200, 200))!!.equals("vless://test"))
            } catch (e: Exception) {
                check("qr-inverted-decodes", false)
            }
            (System.out)!!.println((((("V229: " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
