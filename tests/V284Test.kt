package com.ali.icyng

import java.util.*

open class V284Test {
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
        internal @JvmStatic fun read(n: String?): String? {
            return String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`(("app/src/main/java/com/ali/icyng/" + n))))!!, charset("UTF-8"))
        }
        internal @JvmStatic fun custom(raw: String?): Profile? {
            var p: Profile? = Profile()
            (p)!!.protocol = "custom"
            (p)!!.name = "c"
            ((p)!!.params)!!.put("customKind", "serverless")
            ((p)!!.params)!!.put("rawConfig", raw)
            return p
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Serverless traffic proof decision
            check("serverless-probe-tun", Health.probeRequired(false, false, true))
            check("mitm-probe-exempt", !(Health.probeRequired(false, false, false)))
            // Custom catch-all + arbitrary inbound tag generalization
            var raw: String? = (("{\"inbounds\":[{\"tag\":\"proxy-in\",\"protocol\":\"mixed\",\"port\":10808}]," + "\"outbounds\":[{\"tag\":\"block\",\"protocol\":\"block\"},{\"tag\":\"frag\",\"protocol\":\"vless\",\"settings\":{\"address\":\"example.com\",\"port\":443,\"id\":\"11111111-1111-4111-8111-111111111111\"}}],") + "\"routing\":{\"rules\":[{\"type\":\"field\",\"inboundTag\":[\"proxy-in\"],\"network\":\"tcp\",\"outboundTag\":\"frag\"},{\"type\":\"field\",\"inboundTag\":[\"proxy-in\"],\"network\":\"udp\",\"outboundTag\":\"block\"}]}}")
            var cfg: String? = XrayConfig.build(custom(raw), XrayConfig.Options())
            check("custom-inbound-generalized", ((cfg)!!.contains("\"tun-in\"") && (cfg)!!.contains("proxy-in")))
            check("custom-catchall-frag", ((cfg)!!.lastIndexOf("\"outboundTag\":\"frag\"") > (cfg)!!.indexOf("\"network\":\"udp\"")))
            // Plain direct default + limited rule: catch-all to proxy
            var raw2: String? = ("{\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\"},{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"address\":\"example.com\",\"port\":443,\"id\":\"11111111-1111-4111-8111-111111111111\"}}]," + "\"routing\":{\"rules\":[{\"type\":\"field\",\"domain\":[\"example.com\"],\"outboundTag\":\"proxy\"}]}}")
            var cfg2: String? = XrayConfig.build(custom(raw2), XrayConfig.Options())
            check("custom-catchall-proxy", (cfg2)!!.contains("\"inboundTag\":[\"tun-in\",\"socks-in\"],\"outboundTag\":\"proxy\""))
            // Duplicate outbound tag rejected
            var dup: Boolean = false
            try {
                XrayConfig.build(custom("{\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\"},{\"tag\":\"direct\",\"protocol\":\"vless\"}]}"), XrayConfig.Options())
            } catch (e: Exception) {
                dup = (java.lang.String.valueOf((e)!!.message))!!.contains("duplicate outbound")
            }
            check("custom-dup-outbound", dup)
            // Xray DNS typed parse (kept engine)
            check("dns-doh-port-kept", "https://dns.example.net:8443/dns-query".equals(XrayConfig.normalizeDns("https://dns.example.net:8443/dns-query", "plain")))
            check("dns-mode-doh", "https://1.1.1.1/dns-query".equals(XrayConfig.normalizeDns("1.1.1.1", "doh")))
            check("dns-udp-port-kept", "udp://8.8.8.8:5353".equals(XrayConfig.normalizeDns("udp://8.8.8.8:5353", "plain")))
            check("dns-ipv6-bracket-kept", "https://[2606:4700:4700::1111]:8443/dns-query".equals(XrayConfig.normalizeDns("https://[2606:4700:4700::1111]:8443/dns-query", "plain")))
            check("dns-tcp-kept", "tcp://1.1.1.1".equals(XrayConfig.normalizeDns("tcp://1.1.1.1", "plain")))
            var dnsP284: Profile? = Profile.parse("vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&sni=example.com#dns")
            var dnsO284: XrayConfig.Options? = XrayConfig.Options()
            (dnsO284)!!.dnsServer = "https://dns.example.net:8443/dns-query"
            check("dns-in-xray-config", (XrayConfig.build(dnsP284, dnsO284))!!.contains("https://dns.example.net:8443/dns-query"))
            // Notify-only: dead pending-install helpers are gone.
            check("pending-decision-helper-removed", Updater::class.java.methods.none { it.name == "pendingDecision" })
            check("expected-sha-helper-removed", Updater::class.java.methods.none { it.name == "expectedSha256" })
            check("build-meta-stable", ((Updater.compareVersions("v2.84+build-1", "v2.84") == 0) && !(Updater.isPrereleaseTag("v2.84+build-1"))))
            // Backup sanitize disclosure counts
            var `data`: StoreData.Data? = StoreData.Data()
            var sub: Subscription? = Subscription()
            (sub)!!.allowInsecureHttp = true
            ((sub)!!.customHeaders)!!.put("Authorization", "x")
            ((sub)!!.customHeaders)!!.put("X-A", "y")
            ((`data`)!!.subscriptions)!!.add(sub)
            StoreData.sanitizeBackupImport(`data`)
            check("backup-sanitize-counts", (((((`data`)!!.backupHeadersDropped == 2) && ((`data`)!!.backupInsecureReset == 1)) && ((sub)!!.customHeaders)!!.isEmpty()) && !((sub)!!.allowInsecureHttp)))
            // fec0 private
            check("fec0-private", Routing.isPrivateIp("fec0::1"))
            // Cleanup empty ids distinct
            var e1: Profile? = Profile()
            (e1)!!.id = ""
            (e1)!!.subscriptionId = "s1"
            var e2: Profile? = Profile()
            (e2)!!.id = ""
            (e2)!!.subscriptionId = "s1"
            var s1: Subscription? = Subscription()
            (s1)!!.id = "s1"
            check("cleanup-empty-id", (Subscription.cleanupCandidates(java.util.Arrays.asList(e1, e2), java.util.Arrays.asList(s1), "other"))!!.isEmpty())
            // WARP register flags allowlist
            var api: Profile? = Profile()
            ((api)!!.params)!!.put("fingerprint", "firefox")
            ((api)!!.params)!!.put("finalMask", "x")
            ((api)!!.params)!!.put("dialMode", "oob")
            var ra: MutableList<String?>? = AetherEngine.registerArgs("masque", "/native", api)
            check("warp-register-flags", ((!((ra)!!.contains("--fingerprint")) && !((ra)!!.contains("--final-mask"))) && !((ra)!!.contains("--dial-mode"))))
            // XHTTP splithttp mode + shadowsocks extra
            var xh: Profile? = Profile.parse("vless://33333333-3333-4333-8333-333333333333@example.com:443?type=splithttp&security=tls&mode=bogus#xh")
            check("splithttp-mode", ((xh != null) && ((xh)!!.connectability())!!.equals("unsupported:xhttp-mode")))
            // Source checks: pending record, backup confirm, region fail-closed
            var ma: String? = read("MainActivity.kt")
            check("pending-record-cleanup", ((ma)!!.contains("pendingApkRecord") && !((ma)!!.contains("pending-update-verify"))))
            check("backup-confirm-pass", (ma)!!.contains("password mismatch"))
            check("backup-copy-bool", (ma)!!.contains("fun copySensitive(s: String?): Boolean"))
            var svc: String? = read("IcyVpnService.kt")
            check("region-fail-closed", (((svc)!!.contains("True mismatch: no silent fallback") && (svc)!!.contains("handlePsiphonRegionMismatch")) && (svc)!!.contains("failPsiphonRegion")))
            check("ua-current", (Subscription.DEFAULT_USER_AGENT)!!.equals("IcyNG/2.88"))
            (System.out)!!.println((((("V284: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
