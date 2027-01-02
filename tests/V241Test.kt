package com.ali.icyng

import java.util.*

open class V241Test {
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
            // favoriteIds >4096 chars survives encode/decode (audit v2.40)
            var d: StoreData.Data? = StoreData.Data()
            var fav: StringBuilder? = StringBuilder()
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 200)) {
                if ((i____loop1 > 0)) {
                    (fav)!!.append(',')
                }
                (fav)!!.append(java.lang.String.format("p%024d", i____loop1))
                i____loop1++
            }
            ((d)!!.settings)!!.put("favoriteIds", (fav)!!.toString())
            var back: StoreData.Data? = StoreData.decode(StoreData.encode(d))
            check("favoriteIds-200-roundtrip", ((fav)!!.toString())!!.equals(((back)!!.settings)!!.`get`("favoriteIds")))
            check("favoriteIds-not-dropped", ((back)!!.droppedRecords == 0))
            // oversized non-favorite setting counted, not silent
            var d2: StoreData.Data? = StoreData.Data()
            var big: CharArray? = CharArray(5000)
            Arrays.fill(big, 'x')
            ((d2)!!.settings)!!.put("theme", String((big)!!))
            var back2: StoreData.Data? = StoreData.decode(StoreData.encode(d2))
            check("oversized-setting-counted", (((back2)!!.droppedRecords > 0) && !(((back2)!!.settings)!!.containsKey("theme"))))
            // user rename survives subscription refresh; id unchanged by flag
            var old: Profile? = Profile.parse("vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#Upstream")
            (old)!!.name = "My Name"
            ((old)!!.params)!!.put("userName", "1")
            (old)!!.subscriptionId = "s1"
            (old)!!.manual = false
            (old)!!.id = (old)!!.computeId()
            var fresh: Profile? = Profile.parse("vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#Upstream2")
            check("userName-not-identity", ((old)!!.id)!!.equals((fresh)!!.id))
            var sub: Subscription? = Subscription()
            (sub)!!.id = "s1"
            (sub)!!.url = "https://x.example/sub"
            var mr: Subscription.MergeResult? = Subscription.merge(ArrayList<Profile?>(java.util.Arrays.asList(old)), sub, ArrayList<Profile?>(java.util.Arrays.asList(fresh)), (old)!!.id, false)
            check("rename-survives-refresh", (((((mr)!!.profiles)!!.size == 1) && "My Name".equals((((mr)!!.profiles)!!.`get`(0))!!.name)) && "1".equals((((mr)!!.profiles)!!.`get`(0))!!.`param`("userName"))))
            // without the flag, upstream rename still applies
            var old2: Profile? = Profile.parse("vless://22222222-2222-2222-2222-222222222222@b.example:443?security=tls#Old")
            (old2)!!.subscriptionId = "s1"
            (old2)!!.manual = false
            var fresh2: Profile? = Profile.parse("vless://22222222-2222-2222-2222-222222222222@b.example:443?security=tls#New")
            var mr2: Subscription.MergeResult? = Subscription.merge(ArrayList<Profile?>(java.util.Arrays.asList(old2)), sub, ArrayList<Profile?>(java.util.Arrays.asList(fresh2)), (old2)!!.id, false)
            check("upstream-rename-applies", ((((mr2)!!.profiles)!!.size == 1) && "New".equals((((mr2)!!.profiles)!!.`get`(0))!!.name)))
            // rename sanitize caps + strips bidi
            var clean: String? = Profile.sanitizeName("ab‮cd")
            check("rename-sanitize-bidi", "abcd".equals(clean))
            // subscription refresh clears ping (owner)
            (old)!!.pingMs = (88).toLong()
            (old)!!.tcpPingMs = (44).toLong()
            (old)!!.lastPingKind = "real"
            var fresh3: Profile? = Profile.parse("vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#Upstream3")
            var mr3: Subscription.MergeResult? = Subscription.merge(ArrayList<Profile?>(java.util.Arrays.asList(old)), sub, ArrayList<Profile?>(java.util.Arrays.asList(fresh3)), (old)!!.id, false)
            check("sub-refresh-clears-ping", ((((((mr3)!!.profiles)!!.size == 1) && ((((mr3)!!.profiles)!!.`get`(0))!!.pingMs == (-(2)).toLong())) && ((((mr3)!!.profiles)!!.`get`(0))!!.tcpPingMs == (-(2)).toLong())) && ((((mr3)!!.profiles)!!.`get`(0))!!.lastPingKind)!!.isEmpty()))
            // late ping result after refresh is stale, never resurrects
            var epoch0: Long = (Health.PING_EPOCH)!!.`get`()
            Subscription.merge(ArrayList<Profile?>(), sub, ArrayList<Profile?>(), "", false)
            check("ping-epoch-stale-after-refresh", (Health.pingResultStale(epoch0) && !(Health.pingResultStale((Health.PING_EPOCH)!!.`get`()))))
            // QR content never empty: custom profile falls back to JSON
            var custom: Profile? = Profile()
            (custom)!!.protocol = "custom"
            (custom)!!.name = "C"
            ((custom)!!.params)!!.put("rawConfig", "{\"outbounds\":[]}")
            var qrJson: String? = StoreData.profileJson(custom)
            check("qr-custom-json-nonempty", (((qrJson)!!.length > 10) && (qrJson)!!.contains("custom")))
            var vl: Profile? = Profile.parse("vless://11111111-1111-1111-1111-111111111111@a.example:443?security=reality&pbk=abc&sid=01&flow=xtls-rprx-vision#R")
            check("qr-vless-reality-link", ((vl)!!.toLink())!!.startsWith("vless://"))
            check("switch-on-tap-connected", (((Health.switchOnTap(true, false, "a", "b") && Health.switchOnTap(false, true, "a", "b")) && !(Health.switchOnTap(true, false, "a", "a"))) && !(Health.switchOnTap(false, false, "a", "b"))))
            // scan speed budgets (owner: much faster, best ping not first)
            check("scan-probe-interval", (AetherEngine.ScanSession.PROBE_INTERVAL_MS == (25).toLong()))
            check("scan-probe-timeout", ((AetherEngine.ScanSession.probeTimeoutMs(false) == (1200).toLong()) && (AetherEngine.ScanSession.probeTimeoutMs(true) == (2500).toLong())))
            check("scan-settle", (AetherEngine.ScanSession.SETTLE_MS == (1000).toLong()))
            var ss: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            (ss)!!.record("1.1.1.1:443", (300).toLong())
            check("scan-first-healthy-enough", (ss)!!.enoughCandidates(1))
            (ss)!!.record("2.2.2.2:443", (120).toLong())
            (ss)!!.record("3.3.3.3:443", (200).toLong())
            (ss)!!.record("4.4.4.4:443", (180).toLong())
            (ss)!!.record("5.5.5.5:443", (160).toLong())
            (ss)!!.record("6.6.6.6:443", (140).toLong())
            check("scan-first-wins", ("1.1.1.1:443".equals((ss)!!.bestEndpoint()) && (ss)!!.enoughCandidates(6)))
            // immediate cancel: stop() aborts an in-flight probe to a
            // blackhole SOCKS listener well under its 10s timeout
            try {
                var blackhole: java.net.ServerSocket? = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))
                var accepter: Thread? = Thread({ run __lam2@{
                    try {
                        var s: java.net.Socket? = (blackhole)!!.accept()
                        Thread.sleep((15000).toLong())
                        (s)!!.close()
                    } catch (ignored: Exception) {
                    }
                } })
                (accepter)!!.setDaemon(true)
                (accepter)!!.start()
                var eng: AetherEngine? = AetherEngine()
                var result: LongArray? = longArrayOf((0).toLong())
                var t0: Long = System.currentTimeMillis()
                var probe: Thread? = Thread({ run __lam3@{
                    (result)!![0] = (eng)!!.probeSocksOnce((blackhole)!!.getLocalPort(), 10000, 0)
                } })
                (probe)!!.setDaemon(true)
                (probe)!!.start()
                Thread.sleep((400).toLong())
                (eng)!!.stop()
                (probe)!!.join(3000)
                var elapsed: Long = (System.currentTimeMillis() - t0)
                (System.out)!!.println(((("cancel-probe elapsedMs=" + elapsed) + " result=") + (result)!![0]))
                check("socks-connect-cancel-immediate", (!((probe)!!.isAlive()) && (elapsed < (3000).toLong())))
                var holder: Health.SocketHolder? = Health.SocketHolder()
                (holder)!!.close()
                var late: java.net.Socket? = java.net.Socket()
                check("holder-attach-after-close", !((holder)!!.attach(late)) && (late)!!.isClosed())
                (blackhole)!!.close()
            } catch (e: Exception) {
                check("socks-connect-cancel-immediate", false)
            }
            (System.out)!!.println((((("V241Test: " + passed) + " PASS, ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
