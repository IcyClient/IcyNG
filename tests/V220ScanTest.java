package com.ali.icyng;

import java.net.ServerSocket;
import java.util.Arrays;

/** v2.20 chunk tests: round-by-round Aether endpoint scan (only
 *  really-connected endpoints, lowest measured ping, real cancel),
 *  honest ping (TCPing vs real delay separate, failure exactly -1,
 *  never below elapsed), and animation policy (only while really
 *  running, reduced motion static). */
public class V220ScanTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }

    public static void main(String[] args) throws Exception {
        // ---- Scan session: only really-connected endpoints count
        AetherEngine.ScanSession s = new AetherEngine.ScanSession();
        check("scan-no-result-yet", !s.hasResult()
                && s.bestEndpoint().isEmpty() && s.bestPingMs() == -1);
        check("scan-rejects-failed-probe", !s.record("1.2.3.4:443", -1)
                && !s.hasResult());
        check("scan-rejects-zero-ping", !s.record("1.2.3.4:443", 0)
                && !s.hasResult());
        check("scan-rejects-empty-endpoint", !s.record("", 120)
                && !s.record(null, 120) && !s.hasResult());
        check("scan-rounds-increment", s.nextRound() == 1
                && s.nextRound() == 2 && s.round() == 2);

        // Lowest measured ping wins, scored by median so one lucky
        // sample cannot understate an endpoint.
        check("scan-record-a", s.record("1.1.1.1:443", 300));
        check("scan-record-a2", s.record("1.1.1.1:443", 320));
        check("scan-record-a3", s.record("1.1.1.1:443", 310));
        check("scan-record-b-lucky", s.record("2.2.2.2:443", 40));
        check("scan-record-b-real", s.record("2.2.2.2:443", 900));
        check("scan-record-b-real2", s.record("2.2.2.2:443", 950));
        // First healthy wins (owner v2.56), no lowest-ping hunt.
        check("scan-first-healthy-wins",
                "1.1.1.1:443".equals(s.bestEndpoint())
                        && s.bestPingMs() == 310
                        && s.enoughCandidates(1));
        check("scan-record-c-lower", s.record("3.3.3.3:8443", 180)
                && s.record("3.3.3.3:8443", 190));
        check("scan-lower-later-ignored",
                "1.1.1.1:443".equals(s.bestEndpoint())
                        && s.bestPingMs() == 310);

        // Cancel is real: nothing more is recorded afterwards.
        s.cancel();
        check("scan-cancelled", s.isCancelled()
                && !s.record("4.4.4.4:443", 10)
                && "1.1.1.1:443".equals(s.bestEndpoint()));

        // Round budget by scan mode, grows per round, capped.
        check("scan-round-timeout-turbo",
                AetherEngine.ScanSession.roundTimeoutMs("turbo", 1) == 15_000);
        check("scan-round-timeout-ironclad",
                AetherEngine.ScanSession.roundTimeoutMs("ironclad", 1)
                        == 60_000);
        check("scan-round-timeout-grows-capped",
                AetherEngine.ScanSession.roundTimeoutMs("turbo", 3) == 17_000
                        && AetherEngine.ScanSession.roundTimeoutMs(
                                "ironclad", 99) == 70_000);
        check("scan-backoff-grows-capped",
                AetherEngine.ScanSession.backoffMs(1) == 100
                        && AetherEngine.ScanSession.backoffMs(3) == 400
                        && AetherEngine.ScanSession.backoffMs(99) == 500);

        // ---- Honest ping numbers
        check("ping-ceil-never-below-elapsed",
                Health.pingMsFromNanos(1) == 1
                        && Health.pingMsFromNanos(999_999) == 1
                        && Health.pingMsFromNanos(1_000_000) == 1
                        && Health.pingMsFromNanos(1_000_001) == 2
                        && Health.pingMsFromNanos(250_400_000L) == 251);
        check("ping-zero-is-failure",
                Health.normalizeMeasuredPing(0) == -1
                        && Health.normalizeMeasuredPing(-5) == -1
                        && Health.normalizeMeasuredPing(123) == 123);
        check("ping-median",
                Health.medianPingMs(Arrays.asList(300L, 310L, 320L)) == 310
                        && Health.medianPingMs(Arrays.asList(40L, 900L)) == 900
                        && Health.medianPingMs(Arrays.asList(-1L)) == -1
                        && Health.medianPingMs(null) == -1);
        // Widget: live ping only; stale stored ping never shown;
        // failed live probe is exactly -1, unknown stays unknown.
        check("widget-ping-live-only",
                Health.widgetPingMs(true, 210) == 210
                        && Health.widgetPingMs(true, -1) == -1
                        && Health.widgetPingMs(true, 0) == -1
                        && Health.widgetPingMs(true, Health.PING_UNKNOWN)
                                == Health.PING_UNKNOWN
                        && Health.widgetPingMs(false, 210)
                                == Health.PING_UNKNOWN);

        // Real-delay URL setting really drives the test; broken
        // stored values fall back instead of failing every test.
        check("real-delay-url-setting-used",
                "https://example.com/generate_204".equals(
                        Health.realDelayUrl(
                                " https://example.com/generate_204 "))
                        && Health.REAL_DELAY_URL_DEFAULT.equals(
                                Health.realDelayUrl(""))
                        && Health.REAL_DELAY_URL_DEFAULT.equals(
                                Health.realDelayUrl("http://example.com/"))
                        && Health.REAL_DELAY_URL_DEFAULT.equals(
                                Health.realDelayUrl("not a url"))
                        && Health.REAL_DELAY_URL_DEFAULT.equals(
                                Health.realDelayUrl(null)));

        // ---- Animation policy: only while really running
        check("orbit-connecting-animates",
                Health.orbitAnimating(1, true, 60_000));
        check("orbit-connected-short-pulse-only",
                Health.orbitAnimating(2, true, 0)
                        && Health.orbitAnimating(2, true,
                                Health.CONNECTED_PULSE_MS - 1)
                        && !Health.orbitAnimating(2, true,
                                Health.CONNECTED_PULSE_MS)
                        && !Health.orbitAnimating(2, true, 600_000));
        check("orbit-off-error-static",
                !Health.orbitAnimating(0, true, 0)
                        && !Health.orbitAnimating(3, true, 0));
        check("orbit-reduced-motion-static",
                !Health.orbitAnimating(1, false, 0)
                        && !Health.orbitAnimating(2, false, 0));
        check("scan-anim-only-while-running",
                Health.scanAnimating(true, 1f)
                        && !Health.scanAnimating(false, 1f)
                        && !Health.scanAnimating(true, 0f));

        // ---- Applying a scanned endpoint to the editor
        AetherEditor.Fields f = new AetherEditor.Fields();
        f.protocol = "masque"; f.address = ""; f.port = 0;
        check("apply-rejects-failed-ping",
                !AetherEditor.applyScannedEndpoint(f, "162.159.198.2:1701", -1)
                        && f.address.isEmpty());
        check("apply-rejects-malformed",
                !AetherEditor.applyScannedEndpoint(f, "not an endpoint", 100)
                        && !AetherEditor.applyScannedEndpoint(
                                f, "999.1.1.1:443", 100)
                        && !AetherEditor.applyScannedEndpoint(
                                f, "1.2.3.4:99999", 100)
                        && f.address.isEmpty());
        check("apply-address-port",
                AetherEditor.applyScannedEndpoint(f, "162.159.198.2:1701", 210)
                        && "162.159.198.2".equals(f.address)
                        && f.port == 1701);
        check("apply-ipv6",
                AetherEditor.applyScannedEndpoint(
                        f, "[2606:4700:102::1]:443", 210)
                        && "2606:4700:102::1".equals(f.address)
                        && f.port == 443);
        AetherEditor.Fields two = new AetherEditor.Fields();
        two.protocol = "mim";
        check("apply-outer-hop-two-hop",
                AetherEditor.applyScannedEndpoint(two, "188.114.97.5:2408", 180)
                        && "188.114.97.5:2408".equals(two.outerHop)
                        && two.address.isEmpty());
        two.protocol = "gool";
        check("apply-outer-hop-gool",
                AetherEditor.scannedEndpointIsOuterHop("gool")
                        && !AetherEditor.scannedEndpointIsOuterHop("wg")
                        && !AetherEditor.scannedEndpointIsOuterHop("masque"));

        // ---- Handshake through Psiphon: MASQUE + HTTP/3 forced
        // even for an imported h2/fragment profile.
        Profile hs = new Profile();
        hs.protocol = "aether";
        hs.params.put("protocol", "masque");
        hs.params.put("transport", "h2");
        hs.params.put("fragment", "1");
        hs.params.put("handshake_psiphon", "1");
        hs.params.put("handshake_region", "DE");
        java.util.List<String> hsArgs =
                AetherEngine.buildArgs(hs, "/x", "/y");
        check("handshake-forces-h3",
                hsArgs.contains("--h3") && !hsArgs.contains("--h2")
                        && hsArgs.contains("--handshake-via")
                        && hsArgs.contains("DE")
                        && !hsArgs.contains("--fragment"));
        // Two country pickers stay independent in the model:
        // handshake country does not leak into Psiphon region.
        AetherEditor.Fields cf = new AetherEditor.Fields();
        cf.handshakePsiphon = true;
        cf.handshakeRegion = "DE";
        cf.psiphon = "off";
        cf.psiphonRegion = "";
        Profile cp = AetherEditor.toProfile(cf, null);
        check("two-countries-independent",
                "DE".equals(cp.params.get("handshake_region"))
                        && !cp.params.containsKey("psiphon_region"));

        // ---- QR preview aspect: usable size, cover without stretch
        int[][] sizes = {{176, 144}, {640, 480}, {1280, 720},
                {1920, 1080}, {1440, 1080}};
        int pick = QrDecode.pickPreviewSize(sizes, 1080, 2400);
        check("qr-preview-pick-usable-aspect",
                pick >= 0 && Math.min(sizes[pick][0], sizes[pick][1]) >= 480);
        int[] cover = QrDecode.coverSize(1080, 2400, 1920, 1080, true);
        check("qr-cover-no-stretch",
                cover[0] >= 1080 && cover[1] >= 2400
                        && Math.abs((double) cover[0] / cover[1]
                                - 1080.0 / 1920.0) < 0.01);
        int[] coverLand = QrDecode.coverSize(2400, 1080, 1920, 1080, false);
        check("qr-cover-landscape",
                coverLand[0] >= 2400 && coverLand[1] >= 1080
                        && Math.abs((double) coverLand[0] / coverLand[1]
                                - 1920.0 / 1080.0) < 0.01);

        // ---- Share link: generated fallback, never empty raw
        check("share-link-fallback",
                "vless://x".equals(Health.shareableLink("", "vless://x"))
                        && "vless://y".equals(
                                Health.shareableLink(" vless://y ", "vless://x"))
                        && Health.shareableLink(null, null).isEmpty());

        // ---- Probe failure is exactly -1, never 0/display.
        // (A live loopback SOCKS success check is not run here:
        // Java loopback egress is intercepted in this VM, so it
        // would test the sandbox, not the probe. Real-traffic
        // success through the engine SOCKS is phone proof.)
        AetherEngine engine = new AetherEngine();
        long dead = engine.probeSocksOnce(freePort(), 3000, 1);
        check("probe-socks-dead-exactly-minus1", dead == -1);

        System.out.println("RESULT " + passed + "/" + (passed + failed));
        if (failed > 0) System.exit(1);
    }

    static int freePort() throws Exception {
        try (ServerSocket ss = new ServerSocket(0)) {
            return ss.getLocalPort();
        }
    }

}
