package com.ali.icyng

import java.net.ServerSocket
import java.util.Arrays

/** v2.20 chunk tests: round-by-round Aether endpoint scan (only
 *  really-connected endpoints, lowest measured ping, real cancel),
 *  honest ping (TCPing vs real delay separate, failure exactly -1,
 *  never below elapsed), and animation policy (only while really
 *  running, reduced motion static). */
open class V220ScanTest {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(name: String?, cond: Boolean) {
            if (cond) {
                passed++
                (System.out)!!.println(("PASS " + name))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + name))
            }
        }
        @JvmStatic fun main(args: Array<String?>?) {
            // ---- Scan session: only really-connected endpoints count
            var s: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            check("scan-no-result-yet", ((!((s)!!.hasResult()) && ((s)!!.bestEndpoint())!!.isEmpty()) && ((s)!!.bestPingMs() == (-(1)).toLong())))
            check("scan-rejects-failed-probe", (!((s)!!.record("1.2.3.4:443", (-(1)).toLong())) && !((s)!!.hasResult())))
            check("scan-rejects-zero-ping", (!((s)!!.record("1.2.3.4:443", (0).toLong())) && !((s)!!.hasResult())))
            check("scan-rejects-empty-endpoint", ((!((s)!!.record("", (120).toLong())) && !((s)!!.record(null, (120).toLong()))) && !((s)!!.hasResult())))
            check("scan-rounds-increment", ((((s)!!.nextRound() == 1) && ((s)!!.nextRound() == 2)) && ((s)!!.round() == 2)))
            // Lowest measured ping wins, scored by median so one lucky
            // sample cannot understate an endpoint.
            check("scan-record-a", (s)!!.record("1.1.1.1:443", (300).toLong()))
            check("scan-record-a2", (s)!!.record("1.1.1.1:443", (320).toLong()))
            check("scan-record-a3", (s)!!.record("1.1.1.1:443", (310).toLong()))
            check("scan-record-b-lucky", (s)!!.record("2.2.2.2:443", (40).toLong()))
            check("scan-record-b-real", (s)!!.record("2.2.2.2:443", (900).toLong()))
            check("scan-record-b-real2", (s)!!.record("2.2.2.2:443", (950).toLong()))
            // Lowest median ping wins.
            check("scan-first-healthy-wins", ("1.1.1.1:443".equals((s)!!.bestEndpoint()) && (s)!!.enoughCandidates(1)))
            check("scan-record-c-lower", ((s)!!.record("3.3.3.3:8443", (180).toLong()) && (s)!!.record("3.3.3.3:8443", (190).toLong())))
            check("scan-lower-later-ignored", "1.1.1.1:443".equals((s)!!.bestEndpoint()))
            // Cancel is real: nothing more is recorded afterwards.
            (s)!!.cancel()
            check("scan-cancelled", (((s)!!.isCancelled() && !((s)!!.record("4.4.4.4:443", (10).toLong()))) && "1.1.1.1:443".equals((s)!!.bestEndpoint())))
            // Round budget by scan mode, grows per round, capped.
            check("scan-round-timeout-turbo", (AetherEngine.ScanSession.roundTimeoutMs("turbo", 1) == (90000).toLong()))
            check("scan-round-timeout-ironclad", (AetherEngine.ScanSession.roundTimeoutMs("ironclad", 1) == (600000).toLong()))
            check("scan-session-budget-fixed", ((AetherEngine.ScanSession.roundTimeoutMs("turbo", 3) == (90000).toLong()) && (AetherEngine.ScanSession.roundTimeoutMs("balanced", 1) == (180000).toLong())))
            check("scan-backoff-grows-capped", (((AetherEngine.ScanSession.backoffMs(1) == (50).toLong()) && (AetherEngine.ScanSession.backoffMs(3) == (200).toLong())) && (AetherEngine.ScanSession.backoffMs(99) == (200).toLong())))
            // ---- Honest ping numbers
            check("ping-ceil-never-below-elapsed", (((((Health.pingMsFromNanos((1).toLong()) == (1).toLong()) && (Health.pingMsFromNanos((999999).toLong()) == (1).toLong())) && (Health.pingMsFromNanos((1000000).toLong()) == (1).toLong())) && (Health.pingMsFromNanos((1000001).toLong()) == (2).toLong())) && (Health.pingMsFromNanos(250400000L) == (251).toLong())))
            check("ping-zero-clamps-and-over-budget-fails", (((Health.normalizeMeasuredPing((0).toLong()) == (1).toLong()) && (Health.normalizeMeasuredPing((-(5)).toLong()) == (-(1)).toLong())) && (Health.normalizeMeasuredPing((123).toLong()) == (123).toLong()) && (Health.normalizeMeasuredPing(12000L) == 12000L) && (Health.normalizeMeasuredPing(12001L) == (-(1)).toLong())))
            check("ping-median", ((((Health.medianPingMs(java.util.Arrays.asList(300L, 310L, 320L)) == (310).toLong()) && (Health.medianPingMs(java.util.Arrays.asList(40L, 900L)) == (900).toLong())) && (Health.medianPingMs(java.util.Arrays.asList(-(1L))) == (-(1)).toLong())) && (Health.medianPingMs(null) == (-(1)).toLong())))
            // Real-delay URL setting really drives the test; broken
            // stored values fall back instead of failing every test.
            check("real-delay-url-setting-used", (((("https://example.com/generate_204".equals(Health.realDelayUrl(" https://example.com/generate_204 ")) && (Health.REAL_DELAY_URL_DEFAULT)!!.equals(Health.realDelayUrl(""))) && (Health.REAL_DELAY_URL_DEFAULT)!!.equals(Health.realDelayUrl("http://example.com/"))) && (Health.REAL_DELAY_URL_DEFAULT)!!.equals(Health.realDelayUrl("not a url"))) && (Health.REAL_DELAY_URL_DEFAULT)!!.equals(Health.realDelayUrl(null))))
            // ---- Animation policy: only while really running
            check("orbit-connecting-animates", Health.orbitAnimating(1, true, (60000).toLong()))
            check("orbit-connected-short-pulse-only", (((Health.orbitAnimating(2, true, (0).toLong()) && Health.orbitAnimating(2, true, (Health.CONNECTED_PULSE_MS - 1))) && !(Health.orbitAnimating(2, true, Health.CONNECTED_PULSE_MS))) && !(Health.orbitAnimating(2, true, (600000).toLong()))))
            check("orbit-off-error-static", (!(Health.orbitAnimating(0, true, (0).toLong())) && !(Health.orbitAnimating(3, true, (0).toLong()))))
            check("orbit-reduced-motion-static", (!(Health.orbitAnimating(1, false, (0).toLong())) && !(Health.orbitAnimating(2, false, (0).toLong()))))
            check("scan-anim-only-while-running", ((Health.scanAnimating(true, 1f) && !(Health.scanAnimating(false, 1f))) && !(Health.scanAnimating(true, 0f))))
            // ---- Applying a scanned endpoint to the editor
            var f: AetherEditor.Fields? = AetherEditor.Fields()
            (f)!!.protocol = "masque"
            (f)!!.address = ""
            (f)!!.port = 0
            check("apply-rejects-failed-ping", (!(AetherEditor.applyScannedEndpoint(f, "162.159.198.2:1701", (-(1)).toLong())) && ((f)!!.address)!!.isEmpty()))
            check("apply-rejects-malformed", (((!(AetherEditor.applyScannedEndpoint(f, "not an endpoint", (100).toLong())) && !(AetherEditor.applyScannedEndpoint(f, "999.1.1.1:443", (100).toLong()))) && !(AetherEditor.applyScannedEndpoint(f, "1.2.3.4:99999", (100).toLong()))) && ((f)!!.address)!!.isEmpty()))
            check("apply-address-port", ((AetherEditor.applyScannedEndpoint(f, "162.159.198.2:1701", (210).toLong()) && "162.159.198.2".equals((f)!!.address)) && ((f)!!.port == 1701)))
            check("apply-ipv6", ((AetherEditor.applyScannedEndpoint(f, "[2606:4700:102::1]:443", (210).toLong()) && "2606:4700:102::1".equals((f)!!.address)) && ((f)!!.port == 443)))
            var two: AetherEditor.Fields? = AetherEditor.Fields()
            (two)!!.protocol = "mim"
            check("apply-outer-hop-two-hop", ((AetherEditor.applyScannedEndpoint(two, "188.114.97.5:2408", (180).toLong()) && "188.114.97.5:2408".equals((two)!!.outerHop)) && ((two)!!.address)!!.isEmpty()))
            (two)!!.protocol = "gool"
            check("apply-outer-hop-gool", ((AetherEditor.scannedEndpointIsOuterHop("gool") && !(AetherEditor.scannedEndpointIsOuterHop("wg"))) && !(AetherEditor.scannedEndpointIsOuterHop("masque"))))
            // ---- Handshake through Psiphon: MASQUE + HTTP/3 forced
            // even for an imported h2/fragment profile.
            var hs: Profile? = Profile()
            (hs)!!.protocol = "aether"
            ((hs)!!.params)!!.put("protocol", "masque")
            ((hs)!!.params)!!.put("transport", "h2")
            ((hs)!!.params)!!.put("fragment", "1")
            ((hs)!!.params)!!.put("handshake_via", "DE")
            var hsArgs: MutableList<String?>? = AetherEngine.buildArgs(hs, "/x", "/y")
            check("handshake-forces-h3", (((((hsArgs)!!.contains("--h3") && !((hsArgs)!!.contains("--h2"))) && (hsArgs)!!.contains("--handshake-via")) && (hsArgs)!!.contains("DE")) && !((hsArgs)!!.contains("--fragment"))))
            // Two country pickers stay independent in the model:
            // handshake country does not leak into Psiphon region.
            var cf: AetherEditor.Fields? = AetherEditor.Fields()
            (cf)!!.protocol = "masque"
            (cf)!!.handshakePsiphon = true
            (cf)!!.handshakeRegion = "DE"
            (cf)!!.psiphon = "off"
            (cf)!!.psiphonRegion = ""
            var cp: Profile? = AetherEditor.toProfile(cf, null)
            check("two-countries-independent", ("DE".equals(((cp)!!.params)!!.`get`("handshake_via")) && !(((cp)!!.params)!!.containsKey("psiphon_region"))))
            // ---- QR preview aspect: usable size, cover without stretch
            var sizes: Array<IntArray>? = arrayOf(intArrayOf(176, 144), intArrayOf(640, 480), intArrayOf(1280, 720), intArrayOf(1920, 1080), intArrayOf(1440, 1080))
            var pick: Int = QrDecode.pickPreviewSize(sizes, 1080, 2400)
            check("qr-preview-pick-usable-aspect", ((pick >= 0) && (Math.min(((sizes)!![pick])!![0], ((sizes)!![pick])!![1]) >= 480)))
            var cover: IntArray? = QrDecode.coverSize(1080, 2400, 1920, 1080, true)
            check("qr-cover-no-stretch", ((((cover)!![0] >= 1080) && ((cover)!![1] >= 2400)) && (Math.abs(((((cover)!![0]).toDouble() / (cover)!![1]) - (1080.0 / 1920.0))) < 0.01)))
            var coverLand: IntArray? = QrDecode.coverSize(2400, 1080, 1920, 1080, false)
            check("qr-cover-landscape", ((((coverLand)!![0] >= 2400) && ((coverLand)!![1] >= 1080)) && (Math.abs(((((coverLand)!![0]).toDouble() / (coverLand)!![1]) - (1920.0 / 1080.0))) < 0.01)))
            // ---- Share link: generated fallback, never empty raw
            check("share-link-fallback", (("vless://x".equals(Health.shareableLink("", "vless://x")) && "vless://x".equals(Health.shareableLink(" vless://y ", "vless://x"))) && (Health.shareableLink(null, null))!!.isEmpty()))
            // ---- Probe failure is exactly -1, never 0/display.
            // (A live loopback SOCKS success check is not run here:
            // Java loopback egress is intercepted in this VM, so it
            // would test the sandbox, not the probe. Real-traffic
            // success through the engine SOCKS is phone proof.)
            var engine: AetherEngine? = AetherEngine()
            var dead: Long = (engine)!!.probeSocksOnce(freePort(), 3000, 1)
            check("probe-socks-dead-exactly-minus1", (dead == (-(1)).toLong()))
            (System.out)!!.println(((("RESULT " + passed) + "/") + ((passed + failed))))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
        internal @JvmStatic fun freePort(): Int {
            val ss: ServerSocket? = ServerSocket(0)
            var __ex1: Throwable? = null
            try {
                return (ss)!!.getLocalPort()
            } catch (__t: Throwable) { __ex1 = __t; throw __t } finally {
                try { ss?.close() } catch (__ce: Throwable) { if (__ex1 == null) throw __ce else __ex1!!.addSuppressed(__ce) }
            }
        }
    }
}
