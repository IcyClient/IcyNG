package com.ali.icyng

import java.util.*

open class V230Test {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(name: String?, condition: Boolean) {
            if (condition) {
                passed++
                (System.out)!!.println(("PASS " + name))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + name))
            }
        }
        internal @JvmStatic fun prof(proto: String?, address: String?, port: Int): Profile? {
            var p: Profile? = Profile()
            (p)!!.protocol = proto
            (p)!!.address = address
            (p)!!.port = port
            (p)!!.name = proto
            (p)!!.id = (p)!!.computeId()
            return p
        }
        internal @JvmStatic fun custom(raw: String?): Profile? {
            var p: Profile? = prof("custom", "", 0)
            ((p)!!.params)!!.put("rawConfig", raw)
            return p
        }
        internal @JvmStatic fun throwsBuild(p: Profile?): Boolean {
            return throwsBuild(p, XrayConfig.Options())
        }
        internal @JvmStatic fun throwsBuild(p: Profile?, options: XrayConfig.Options?): Boolean {
            try {
                XrayConfig.build(p, options)
                return false
            } catch (expected: IllegalArgumentException) {
                return true
            }
        }
        internal @JvmStatic fun count(text: String?, needle: String?): Int {
            var result: Int = 0
            var at____loop1: Int = (text)!!.indexOf((needle)!!)
            __loop1@ while ((at____loop1 >= 0)) {
                result++
                at____loop1 = (text)!!.indexOf((needle)!!, (at____loop1 + (needle)!!.length))
            }
            return result
        }
        internal @JvmStatic fun cappedProfile(id: String?): Profile? {
            var p: Profile? = prof("vless", (id + ".example"), 443)
            (p)!!.credential = "11111111-1111-1111-1111-111111111111"
            (p)!!.id = id
            return p
        }
        @JvmStatic fun main(args: Array<String?>?) {
            var base: String? = (("\"outbounds\":[" + "{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}},") + "{\"tag\":\"direct\",\"protocol\":\"freedom\"}]")
            // Health monitor ownership and UI busy/warning decisions.
            check("health-stale-generation-none", (Health.healthAction(false, true, 3, false) == Health.HealthAction.NONE))
            check("health-stopped-none", (Health.healthAction(true, false, 3, false) == Health.HealthAction.NONE))
            check("health-scan-waits-without-claim", (Health.healthAction(true, true, 3, true) == Health.HealthAction.WAIT_SCAN))
            check("health-current-restarts", (Health.healthAction(true, true, 3, false) == Health.HealthAction.RESTART))
            check("health-below-threshold-none", (Health.healthAction(true, true, 2, false) == Health.HealthAction.NONE))
            check("connect-busy-service-connecting", Health.connectBusy(false, false, true))
            check("connect-busy-idle", !(Health.connectBusy(false, false, false)))
            check("next-connection-warning-killswitch", Health.nextConnectionWarning("killSwitch", true))
            check("next-connection-warning-lan", Health.nextConnectionWarning("lanShare", true))
            check("next-connection-warning-idle", !(Health.nextConnectionWarning("killSwitch", false)))
            check("next-connection-warning-other", !(Health.nextConnectionWarning("theme", true)))
            // Custom direct guards: empty mechanisms and broad matchers.
            check("dialmode-none-freedom-rejected", throwsBuild(custom(("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\"," + "\"streamSettings\":{\"sockopt\":{\"dialMode\":\"none\"}}}]}"))))
            check("dialmode-normal-freedom-rejected", throwsBuild(custom(("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\"," + "\"streamSettings\":{\"sockopt\":{\"dialMode\":\"normal\"}}}]}"))))
            check("finalmask-empty-tcp-rejected", throwsBuild(custom(("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\"," + "\"streamSettings\":{\"finalMask\":{\"tcp\":[]}}}]}"))))
            check("finalmask-real-entry-kept", !(throwsBuild(custom(("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\"," + "\"streamSettings\":{\"finalMask\":{\"tcp\":[{\"type\":\"fragment\"}]}}}]}")))))
            check("split-cidr-across-rules-rejected", throwsBuild(custom((((("{" + base) + ",\"routing\":{\"rules\":[") + "{\"ip\":[\"0.0.0.0/1\"],\"outboundTag\":\"direct\"},") + "{\"ip\":[\"128.0.0.0/1\"],\"outboundTag\":\"direct\"}]}}"))))
            check("regexp-dot-global-rejected", throwsBuild(custom(((("{" + base) + ",\"routing\":{\"rules\":[") + "{\"domain\":[\"regexp:.\"],\"outboundTag\":\"direct\"}]}}"))))
            check("keyword-dot-global-rejected", throwsBuild(custom(((("{" + base) + ",\"routing\":{\"rules\":[") + "{\"domain\":[\"keyword:.\"],\"outboundTag\":\"direct\"}]}}"))))
            check("regexp-iran-scoped-kept", !(throwsBuild(custom(((("{" + base) + ",\"routing\":{\"rules\":[") + "{\"domain\":[\"regexp:.+\\\\.ir\$\"],\"outboundTag\":\"direct\"}]}}")))))
            check("network-only-direct-rejected", throwsBuild(custom(((("{" + base) + ",\"routing\":{\"rules\":[") + "{\"network\":\"tcp,udp\",\"outboundTag\":\"direct\"}]}}"))))
            check("source-catchall-direct-rejected", throwsBuild(custom(((("{" + base) + ",\"routing\":{\"rules\":[") + "{\"source\":[\"0.0.0.0/0\"],\"outboundTag\":\"direct\"}]}}"))))
            check("sourceport-all-direct-rejected", throwsBuild(custom(((("{" + base) + ",\"routing\":{\"rules\":[") + "{\"sourcePort\":\"1-65535\",\"outboundTag\":\"direct\"}]}}"))))
            check("source-scoped-direct-kept", !(throwsBuild(custom(((("{" + base) + ",\"routing\":{\"rules\":[") + "{\"source\":[\"192.168.0.0/16\"],\"outboundTag\":\"direct\"}]}}")))))
            // Custom DNS: IPv4-mapped private resolver is replaced.
            var customDns: String? = XrayConfig.build(custom(((("{" + base) + ",\"dns\":{\"servers\":[") + "\"https://[::ffff:127.0.0.1]/dns-query\",\"9.9.9.9\"]}}")), XrayConfig.Options())
            check("custom-dns-mapped-private-removed", (!((customDns)!!.contains("::ffff:127.0.0.1")) && ((customDns)!!.contains("https://8.8.8.8/dns-query") && (customDns)!!.contains("9.9.9.9"))))
            check("routing-mapped-loopback-private", Routing.isPrivateIp("::ffff:127.0.0.1"))
            check("routing-mapped-hex-loopback-private", Routing.isPrivateIp("::ffff:7f00:1"))
            check("routing-mapped-public-not-private", !(Routing.isPrivateIp("::ffff:8.8.8.8")))
            // FakeDNS must be mapped on every normal inbound.
            var normal: Profile? = prof("vless", "example.com", 443)
            (normal)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((normal)!!.params)!!.put("security", "tls")
            var fakeOptions: XrayConfig.Options? = XrayConfig.Options()
            (fakeOptions)!!.fakeDns = true
            (fakeOptions)!!.sniffingEnabled = false
            (fakeOptions)!!.sniffingRouteOnly = true
            var fakeConfig: String? = XrayConfig.build(normal, fakeOptions)
            // R3-29/R3-30: domain-scoped fakedns server, no
            // explicit pool block; destOverride on inbounds;
            // routeOnly stays the user's setting with fakeDns.
            check("fakedns-destoverride-all-inbounds", (count(fakeConfig, "\"fakedns\"") >= 4))
            check("fakedns-forces-sniffing", (fakeConfig)!!.contains("\"sniffing\":{\"enabled\":true"))
            check("fakedns-keeps-route-only", (fakeConfig)!!.contains("\"routeOnly\":true"))
            // LAN sharing applies to custom configs with authentication.
            var lanOptions: XrayConfig.Options? = XrayConfig.Options()
            (lanOptions)!!.lanShare = true
            (lanOptions)!!.proxyUser = "lan-user"
            (lanOptions)!!.proxyPass = "lan-pass"
            var lanConfig: String? = XrayConfig.build(custom(((((("{" + base) + ",\"routing\":{\"rules\":[{") + "\"inboundTag\":\"mixed-in\",") + "\"domain\":[\"geosite:ir\"],") + "\"outboundTag\":\"direct\"}]}}")), lanOptions)
            check("custom-lan-socks-present", ((lanConfig)!!.contains("\"tag\":\"socks-lan\"") && (lanConfig)!!.contains("\"port\":10810")))
            check("custom-lan-http-present", ((lanConfig)!!.contains("\"tag\":\"http-lan\"") && (lanConfig)!!.contains("\"port\":10811")))
            check("custom-lan-authenticated", (count(lanConfig, "\"user\":\"lan-user\"") >= 2))
            check("custom-lan-routing-tags", ((lanConfig)!!.contains("\"socks-lan\"") && (lanConfig)!!.contains("\"http-lan\"")))
            // Imported inbound collisions and ranges.
            var inboundConfig: String? = XrayConfig.build(custom(((((("{" + base) + ",\"inbounds\":[") + "{\"tag\":\"tun-in\",\"protocol\":\"tun\"},") + "{\"tag\":\"mixed-in\",\"protocol\":\"mixed\",") + "\"port\":\"10808-10810\"}]}")), XrayConfig.Options())
            check("custom-imported-tun-dropped", (count(inboundConfig, "\"tag\":\"tun-in\"") == 1))
            check("custom-range-socks-not-duplicated", ((inboundConfig)!!.contains("10808-10810") && !((inboundConfig)!!.contains("\"tag\":\"socks-in\""))))
            var duplicateTags: String? = XrayConfig.build(custom((((("{" + base) + ",\"inbounds\":[") + "{\"tag\":\"same\",\"protocol\":\"socks\",\"port\":12000},") + "{\"tag\":\"same\",\"protocol\":\"http\",\"port\":12001}]}")), XrayConfig.Options())
            check("custom-duplicate-inbound-tags-renamed", ((count(duplicateTags, "\"tag\":\"same\"") == 1) && (duplicateTags)!!.contains("\"tag\":\"imported-same\"")))
            // v2.45: non-proxy inbounds are dropped by whitelist, so
            // no port conflict and no unauthenticated service remains.
            check("custom-nonproxy-inbound-dropped", !((XrayConfig.build(custom((((("{" + base) + ",\"inbounds\":[{") + "\"tag\":\"dokodemo-in\",\"protocol\":\"dokodemo-door\",") + "\"port\":\"10808-10810\"}]}")), XrayConfig.Options(), true))!!.contains("dokodemo")))
            // A valid pin behind an invalid alias wins over insecure.
            var pin: String? = "a".repeat(64)
            var pinned: Profile? = Profile.parse(((("vless://11111111-1111-1111-1111-111111111111@example.com:443" + "?security=tls&type=tcp&insecure=1&pinSHA256=x&pcs=") + pin) + "#pinned"))
            check("pin-valid-alias-found", (((pinned != null) && (pin)!!.equals((pinned)!!.firstValidPin())) && (pinned)!!.hasValidPin()))
            check("pin-valid-alias-connectable", ((pinned != null) && "ready".equals((pinned)!!.connectability())))
            if ((pinned != null)) {
                ((pinned)!!.params)!!.put("user_allow_insecure", "1")
                var xrayPinned: String? = XrayConfig.build(pinned, XrayConfig.Options())
                check("pin-xray-emitted-no-insecure", (((xrayPinned)!!.contains("pinnedPeerCertSha256") && (xrayPinned)!!.contains((pin)!!)) && !((xrayPinned)!!.contains("allowInsecure"))))
            } else {
                check("pin-xray-emitted-no-insecure", false)
            }
            var pinnedUpper: Profile? = Profile.parse(((("vless://11111111-1111-1111-1111-111111111111@example.com:443" + "?security=tls&PCS=") + pin) + "#pinned-upper"))
            check("pin-alias-case-insensitive", ((pinnedUpper != null) && (pin)!!.equals((pinnedUpper)!!.firstValidPin())))
            // Store caps are explicit at import/merge time.
            var manualCurrent: MutableList<Profile?>? = ArrayList<Profile?>()
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < (StoreData.MAX_PROFILES - 1))) {
                (manualCurrent)!!.add(cappedProfile(("manual-" + i____loop2)))
                i____loop2++
            }
            var manualAdded: Int = Subscription.addManual(manualCurrent, java.util.Arrays.asList(cappedProfile("manual-new-1"), cappedProfile("manual-new-2"), cappedProfile("manual-new-3")))
            check("manual-import-cap-explicit", ((manualAdded == 1) && ((manualCurrent)!!.size == StoreData.MAX_PROFILES)))
            var mergeCurrent: MutableList<Profile?>? = ArrayList<Profile?>()
            var i____loop3: Int = 0
            __loop3@ while ((i____loop3 < (StoreData.MAX_PROFILES - 1))) {
                var old: Profile? = cappedProfile(("merge-old-" + i____loop3))
                (old)!!.subscriptionId = "other-subscription"
                (mergeCurrent)!!.add(old)
                i____loop3++
            }
            var mergeSub: Subscription? = Subscription()
            (mergeSub)!!.url = "https://example.com/subscription"
            (mergeSub)!!.id = Subscription.idForUrl((mergeSub)!!.url)
            var mergeResult: Subscription.MergeResult? = Subscription.merge(mergeCurrent, mergeSub, java.util.Arrays.asList(cappedProfile("merge-new-1"), cappedProfile("merge-new-2"), cappedProfile("merge-new-3")), "")
            check("subscription-merge-cap-explicit", ((((mergeResult)!!.added == 1) && ((mergeResult)!!.capped == 2)) && (((mergeResult)!!.profiles)!!.size == StoreData.MAX_PROFILES)))
            // Subscription URLs and redirect validation share this guard.
            check("subscription-private-ipv4-rejected", "private-host".equals(Subscription.validateUrl("https://192.168.1.1/sub")))
            check("subscription-loopback-rejected", "private-host".equals(Subscription.validateUrl("https://127.0.0.1/sub")))
            check("subscription-mapped-loopback-rejected", "private-host".equals(Subscription.validateUrl("https://[::ffff:127.0.0.1]/sub")))
            check("subscription-integer-loopback-rejected", "private-host".equals(Subscription.validateUrl("https://2130706433/sub")))
            check("subscription-172-private-rejected", "private-host".equals(Subscription.validateUrl("https://172.16.0.1/sub")))
            check("subscription-localhost-rejected", "private-host".equals(Subscription.validateUrl("https://localhost/sub")))
            check("subscription-public-https-kept", (Subscription.validateUrl("https://example.com/sub"))!!.isEmpty())
            // Aether/Psiphon tactics cannot hide proxy keys with escapes.
            var aetherTactics: Profile? = prof("aether", "", 0)
            ((aetherTactics)!!.params)!!.put("protocol", "masque")
            ((aetherTactics)!!.params)!!.put("psiphon_tactics", "{\"\\u0075pstream\\u0050roxy\":{}}")
            check("aether-tactics-unicode-escape-rejected", "unsupported:psiphon-tactics".equals((aetherTactics)!!.connectability()))
            var psiphonTactics: Profile? = prof("aether", "", 0)
            ((psiphonTactics)!!.params)!!.put("protocol", "masque")
            ((psiphonTactics)!!.params)!!.put("psiphon", "only")
            ((psiphonTactics)!!.params)!!.put("psiphon_tactics", "{\"\\u0075pstream\\u0050roxy\":{}}")
            check("psiphon-tactics-unicode-escape-rejected", "unsupported:psiphon-tactics".equals((psiphonTactics)!!.connectability()))
            var aetherEndpoint: Profile? = prof("aether", "", 0)
            ((aetherEndpoint)!!.params)!!.put("protocol", "masque")
            ((aetherEndpoint)!!.params)!!.put("api_address", "172.16.0.1:443")
            ((aetherEndpoint)!!.params)!!.put("dns", "172.16.0.53")
            check("aether-private-172-endpoint-rejected", "unsupported:aether-endpoint".equals((aetherEndpoint)!!.connectability()))
            // Inverted QR works through both camera decode paths.
            try {
                var writer: com.google.zxing.qrcode.QRCodeWriter? = com.google.zxing.qrcode.QRCodeWriter()
                var matrix: com.google.zxing.common.BitMatrix? = (writer)!!.encode("vless://inverted-camera", com.google.zxing.BarcodeFormat.QR_CODE, 200, 200)
                var size: Int = 400
                var frame: ByteArray? = ByteArray((size * size))
                var y____loop4: Int = 0
                __loop4@ while ((y____loop4 < 200)) {
                    var x____loop5: Int = 0
                    __loop5@ while ((x____loop5 < 200)) {
                        (frame)!![(((((y____loop4 + 100)) * size) + x____loop5) + 100)] = ((if ((matrix)!!.`get`(x____loop5, y____loop4)) 255 else 0)).toByte()
                        x____loop5++
                    }
                    y____loop4++
                }
                check("qr-inverted-frame-decodes", "vless://inverted-camera".equals(QrDecode.decodeFrame(frame, size, size)))
                check("qr-inverted-center-decodes", "vless://inverted-camera".equals(QrDecode.decodeCenter(frame, size, size)))
            } catch (e: Exception) {
                check("qr-inverted-frame-decodes", false)
                check("qr-inverted-center-decodes", false)
            }
            // Manual VMess rename preserves security/advanced fields.
            var vmess: Profile? = Profile.parse(((("vmess://11111111-1111-1111-1111-111111111111@example.com:443" + "?security=tls&type=tcp&allowInsecure=1&alpn=h2&pcs=") + pin) + "&ech=AAE=&finalMask=fragment&mux=1&dialMode=oob#old"))
            var fields: ManualProfile.Fields? = (if ((vmess == null)) null else ManualProfile.fromProfile(vmess))
            if ((fields != null)) {
                (fields)!!.name = "renamed"
            }
            var edited: Profile? = (if ((fields == null)) null else ManualProfile.toEditedProfile(fields))
            check("manual-vmess-roundtrip-builds", (edited != null))
            check("manual-vmess-insecure-preserved", ((edited != null) && (edited)!!.insecureFlag()))
            check("manual-vmess-alpn-preserved", ((edited != null) && "h2".equals((edited)!!.`param`("alpn"))))
            check("manual-vmess-pin-preserved", ((edited != null) && (pin)!!.equals((edited)!!.firstValidPin())))
            check("manual-vmess-advanced-preserved", (((((edited != null) && "AAE=".equals((edited)!!.`param`("ech"))) && "fragment".equals((edited)!!.`param`("finalMask"))) && "1".equals((edited)!!.`param`("mux"))) && "oob".equals((edited)!!.`param`("dialMode"))))
            (System.out)!!.println((((("V230: " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
