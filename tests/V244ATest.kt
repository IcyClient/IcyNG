package com.ali.icyng

import java.io.*
import java.net.*
import java.util.*

open class V244ATest {
    /** Minimal SOCKS5 server over piped streams (this VM
         *  intercepts Java loopback sockets, so no real listener);
         *  requires user/pass and records what the client sent. */
    internal open class FakeSocks : Runnable {
        internal @JvmField val serverIn: PipedInputStream? = PipedInputStream()
        internal @JvmField val serverOut: PipedOutputStream? = PipedOutputStream()
        internal @JvmField val clientIn: PipedInputStream? = PipedInputStream()
        internal @JvmField val clientOut: PipedOutputStream? = PipedOutputStream()
        internal @Volatile @JvmField var seenUser: String? = ""
        internal @Volatile @JvmField var seenPass: String? = ""
        internal @Volatile @JvmField var seenHost: String? = ""
        internal @Volatile @JvmField var seenPort: Int = -(1)
        internal @Volatile @JvmField var authRejected: Boolean = false
        internal constructor() : super() {
            (serverIn)!!.connect(clientOut)
            (clientIn)!!.connect(serverOut)
        }
        override fun run() {
            try {
                var `in`: InputStream? = serverIn
                var `out`: OutputStream? = serverOut
                var ver: Int = (`in`)!!.read()
                var n: Int = (`in`)!!.read()
                var methods: ByteArray? = ByteArray(n)
                var off: Int = 0
                __loop1@ while ((off < n)) {
                    var r: Int = (`in`)!!.read(methods, off, (n - off))
                    if ((r < 0)) {
                        break@__loop1
                    }
                    off = (off + r)
                }
                var offersAuth: Boolean = false
                __loop2@ for (m in (methods)!!) {
                    if (((m).toInt() == 2)) {
                        offersAuth = true
                    }
                }
                if (((ver != 5) || !(offersAuth))) {
                    (`out`)!!.write(byteArrayOf((5).toByte(), (0xFF).toByte()))
                    (`out`)!!.flush()
                    return
                }
                (`out`)!!.write(byteArrayOf((5).toByte(), (2).toByte()))
                (`out`)!!.flush()
                var aver: Int = (`in`)!!.read()
                var ulen: Int = (`in`)!!.read()
                var u: ByteArray? = ByteArray(ulen)
                off = 0
                __loop3@ while ((off < ulen)) {
                    var r: Int = (`in`)!!.read(u, off, (ulen - off))
                    if ((r < 0)) {
                        break@__loop3
                    }
                    off = (off + r)
                }
                var plen: Int = (`in`)!!.read()
                var pw: ByteArray? = ByteArray(plen)
                off = 0
                __loop4@ while ((off < plen)) {
                    var r: Int = (`in`)!!.read(pw, off, (plen - off))
                    if ((r < 0)) {
                        break@__loop4
                    }
                    off = (off + r)
                }
                seenUser = String((u)!!, charset("UTF-8"))
                seenPass = String((pw)!!, charset("UTF-8"))
                var ok: Boolean = (((aver == 1) && "icyng".equals(seenUser)) && "synthetic-pass".equals(seenPass))
                authRejected = !(ok)
                (`out`)!!.write(byteArrayOf((1).toByte(), ((if (ok) 0 else 1)).toByte()))
                (`out`)!!.flush()
                if (!(ok)) {
                    return
                }
                var rver: Int = (`in`)!!.read()
                var cmd: Int = (`in`)!!.read()
                (`in`)!!.read()
                var atyp: Int = (`in`)!!.read()
                if ((((rver != 5) || (cmd != 1)) || (atyp != 3))) {
                    return
                }
                var hlen: Int = (`in`)!!.read()
                var h: ByteArray? = ByteArray(hlen)
                off = 0
                __loop5@ while ((off < hlen)) {
                    var r: Int = (`in`)!!.read(h, off, (hlen - off))
                    if ((r < 0)) {
                        break@__loop5
                    }
                    off = (off + r)
                }
                seenHost = String((h)!!, charset("UTF-8"))
                seenPort = (((`in`)!!.read() shl 8) or (`in`)!!.read())
                (`out`)!!.write(byteArrayOf((5).toByte(), (0).toByte(), (0).toByte(), (1).toByte(), (127).toByte(), (0).toByte(), (0).toByte(), (1).toByte(), (0).toByte(), (0).toByte()))
                (`out`)!!.flush()
                var b: Int = (`in`)!!.read()
                if ((b >= 0)) {
                    (`out`)!!.write(b)
                    (`out`)!!.flush()
                }
            } catch (ignored: Exception) {
            }
        }
    }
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
        @JvmStatic fun main(a: Array<String?>?) {
            // 1) Stale stats thread must not publish/zero new session.
            check("stats-publish-own-gen", Health.statsPublishAllowed(7, 7, true, true))
            check("stats-publish-stale-gen", !(Health.statsPublishAllowed(6, 7, true, true)))
            check("stats-publish-not-owner", !(Health.statsPublishAllowed(7, 7, true, false)))
            check("stats-publish-stopped", !(Health.statsPublishAllowed(7, 7, false, true)))
            // 2) Health verdict: not solely frozen byte counters.
            check("health-probe-ok-alive", (Health.healthProbeVerdict(true, (0).toLong(), (-(1)).toLong(), (0).toLong()) == Health.ProbeVerdict.ALIVE))
            check("health-bytes-advance-alive", (Health.healthProbeVerdict(false, (300000).toLong(), (60000).toLong(), (0).toLong()) == Health.ProbeVerdict.ALIVE))
            check("health-stale-stats-inconclusive", (Health.healthProbeVerdict(false, (0).toLong(), (60000).toLong(), (0).toLong()) == Health.ProbeVerdict.INCONCLUSIVE))
            check("health-no-stats-yet-inconclusive", (Health.healthProbeVerdict(false, (0).toLong(), (-(1)).toLong(), (0).toLong()) == Health.ProbeVerdict.INCONCLUSIVE))
            check("health-heavy-load-inconclusive", (Health.healthProbeVerdict(false, (0).toLong(), (1000).toLong(), (2000000).toLong()) == Health.ProbeVerdict.INCONCLUSIVE))
            check("health-fresh-stats-dead", (Health.healthProbeVerdict(false, (0).toLong(), (1000).toLong(), (0).toLong()) == Health.ProbeVerdict.DEAD))
            // 3) Live ping under heavy load (direct counts too).
            var total: Long = Health.totalSpeedBytesPerSec((100).toLong(), (200).toLong(), (300).toLong(), (400).toLong())
            check("total-speed-incl-direct", (total == (1000).toLong()))
            check("liveping-start-light", Health.livePingShouldStart((500000).toLong()))
            check("liveping-start-heavy-direct", !(Health.livePingShouldStart(Health.totalSpeedBytesPerSec((0).toLong(), (0).toLong(), (600000).toLong(), (600000).toLong()))))
            check("liveping-accept-light", Health.livePingAccept((120).toLong(), (100000).toLong(), (200000).toLong()))
            check("liveping-reject-load-spike", !(Health.livePingAccept((900).toLong(), (100000).toLong(), (5000000).toLong())))
            check("liveping-reject-failed", !(Health.livePingAccept((-(1)).toLong(), (0).toLong(), (0).toLong())))
            // 4) MITM/Serverless watchdog.
            check("watchdog-alive", (Health.watchdogAction(true, true, 0, true) == Health.WatchdogAction.NONE))
            check("watchdog-core-dead-restart", (Health.watchdogAction(false, false, 1, true) == Health.WatchdogAction.RESTART))
            check("watchdog-core-dead-noauto-stop", (Health.watchdogAction(false, false, 1, false) == Health.WatchdogAction.STOP_ERROR))
            check("watchdog-socks-miss-1-2-wait", (Health.watchdogAction(true, false, 2, true) == Health.WatchdogAction.NONE))
            check("watchdog-socks-miss-3-restart", (Health.watchdogAction(true, false, 3, true) == Health.WatchdogAction.RESTART))
            // 5) Geo asset guard at connect.
            check("geo-bundled-exact", Health.geoAssetUsable(true, (1000).toLong(), (1000).toLong(), false))
            check("geo-bundled-truncated", !(Health.geoAssetUsable(true, (500).toLong(), (1000).toLong(), false)))
            check("geo-missing", !(Health.geoAssetUsable(false, (0).toLong(), (1000).toLong(), false)))
            check("geo-empty", !(Health.geoAssetUsable(true, (0).toLong(), (0).toLong(), false)))
            check("geo-user-updated-any-size", Health.geoAssetUsable(true, (1234).toLong(), (1000).toLong(), true))
            check("geo-unknown-size-nonempty", Health.geoAssetUsable(true, (1234).toLong(), (-(1)).toLong(), false))
            // 6) Loopback proxy auth in generated configs.
            var v: Profile? = prof("vless", "example.com", 443)
            (v)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((v)!!.params)!!.put("security", "tls")
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.loopbackUser = "icyng"
            (o)!!.loopbackPass = "synthetic-pass"
            var cfg: String? = XrayConfig.build(v, o)
            check("loopback-socks-auth", (((cfg)!!.contains("\"tag\":\"socks-in\"") && (cfg)!!.contains("\"auth\":\"password\"")) && (cfg)!!.contains("\"user\":\"icyng\"")))
            check("loopback-no-noauth", !((cfg)!!.contains("\"auth\":\"noauth\"")))
            var httpIn: Int = (cfg)!!.indexOf("\"tag\":\"http-in\"")
            check("loopback-http-auth", (((httpIn >= 0) && ((cfg)!!.substring(httpIn))!!.contains("\"accounts\"")) && ((cfg)!!.substring(httpIn))!!.contains("synthetic-pass")))
            // Half credentials rejected.
            var threw: Boolean = false
            try {
                var bad: XrayConfig.Options? = XrayConfig.Options()
                (bad)!!.loopbackUser = "icyng"
                XrayConfig.build(v, bad)
            } catch (e: IllegalArgumentException) {
                threw = true
            }
            check("loopback-half-creds-rejected", threw)
            // shallowCopy keeps loopback/engine creds (buildSocksHop).
            var copy: XrayConfig.Options? = XrayConfig.shallowCopy(o)
            check("shallow-copy-loopback-creds", ("icyng".equals((copy)!!.loopbackUser) && "synthetic-pass".equals((copy)!!.loopbackPass)))
            // Custom MITM/Serverless mixed inbound gets session auth.
            var c: Profile? = prof("custom", "", 0)
            ((c)!!.params)!!.put("rawConfig", (((("{\"inbounds\":[{\"tag\":\"mixed-in\",\"protocol\":\"mixed\"," + "\"port\":10808,\"settings\":{\"udp\":true}}],") + "\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",") + "\"settings\":{}},{\"tag\":\"direct\",") + "\"protocol\":\"freedom\"}]}"))
            var cc: String? = XrayConfig.build(c, o)
            check("custom-mixed-auth", ((((cc)!!.contains("mixed-in") && (cc)!!.contains("\"auth\":\"password\"")) && (cc)!!.contains("\"user\":\"icyng\"")) && !((cc)!!.contains("\"auth\":\"noauth\""))))
            // Xray hop credentials for the engine socks hop.
            var hopO: XrayConfig.Options? = XrayConfig.Options()
            (hopO)!!.loopbackUser = "icyng"
            (hopO)!!.loopbackPass = "synthetic-pass"
            (hopO)!!.engineSocksUser = "icyng"
            (hopO)!!.engineSocksPass = "synthetic-pass"
            var hop: String? = XrayConfig.buildSocksHop(AetherEngine.SOCKS_PORT, hopO)
            check("engine-hop-presents-creds", ((hop)!!.contains("\"user\":\"icyng\"") && (hop)!!.contains("\"pass\":\"synthetic-pass\"")))
            // Authenticated SOCKS handshake over piped streams.
            var fake: V244ATest.FakeSocks? = V244ATest.FakeSocks()
            var t: Thread? = Thread(fake)
            (t)!!.setDaemon(true)
            (t)!!.start()
            Health.socksHandshake((fake)!!.clientIn, (fake)!!.clientOut, "icyng", "synthetic-pass", "example.com", 443)
            ((fake)!!.clientOut)!!.write(42)
            ((fake)!!.clientOut)!!.flush()
            check("socks-auth-stream", (((fake)!!.clientIn)!!.read() == 42))
            (t)!!.join(3000)
            check("socks-auth-sent", (((("icyng".equals((fake)!!.seenUser) && "synthetic-pass".equals((fake)!!.seenPass)) && "example.com".equals((fake)!!.seenHost)) && ((fake)!!.seenPort == 443)) && !((fake)!!.authRejected)))
            var fake2: V244ATest.FakeSocks? = V244ATest.FakeSocks()
            var t2: Thread? = Thread(fake2)
            (t2)!!.setDaemon(true)
            (t2)!!.start()
            var rejected: Boolean = false
            try {
                Health.socksHandshake((fake2)!!.clientIn, (fake2)!!.clientOut, "icyng", "wrong-pass", "example.com", 443)
            } catch (e: Exception) {
                rejected = true
            }
            (t2)!!.join(3000)
            check("socks-wrong-pass-rejected", (rejected && (fake2)!!.authRejected))
            check("scan-probe-fast-early", (AetherEngine.ScanSession.probeTimeoutMs(false, 1) == (1200).toLong()))
            check("scan-probe-escalates", (((AetherEngine.ScanSession.probeTimeoutMs(false, 3) == (2400).toLong()) && (AetherEngine.ScanSession.probeTimeoutMs(false, 5) == (4800).toLong())) && (AetherEngine.ScanSession.probeTimeoutMs(true, 5) == (10000).toLong())))
            check("scan-single-session", !(AetherEngine.ScanSession().enoughCandidates(1)))
            (System.out)!!.println((((("V244ATest: " + passed) + " PASS, ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
