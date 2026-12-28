package com.ali.icyng;

import java.util.*;

public class V230Test {
    static int passed = 0, failed = 0;

    static void check(String name, boolean condition) {
        if (condition) {
            passed++;
            System.out.println("PASS " + name);
        } else {
            failed++;
            System.out.println("FAIL " + name);
        }
    }

    static Profile prof(String proto, String address, int port) {
        Profile p = new Profile();
        p.protocol = proto;
        p.address = address;
        p.port = port;
        p.name = proto;
        p.id = p.computeId();
        return p;
    }

    static Profile custom(String raw) {
        Profile p = prof("custom", "", 0);
        p.params.put("rawConfig", raw);
        return p;
    }

    static boolean throwsBuild(Profile p) {
        return throwsBuild(p, new XrayConfig.Options());
    }

    static boolean throwsBuild(Profile p, XrayConfig.Options options) {
        try {
            XrayConfig.build(p, options);
            return false;
        } catch (IllegalArgumentException expected) {
            return true;
        }
    }

    static int count(String text, String needle) {
        int result = 0;
        for (int at = text.indexOf(needle); at >= 0;
             at = text.indexOf(needle, at + needle.length())) {
            result++;
        }
        return result;
    }

    static Profile cappedProfile(String id) {
        Profile p = prof("vless", id + ".example", 443);
        p.credential = "11111111-1111-1111-1111-111111111111";
        p.id = id;
        return p;
    }

    public static void main(String[] args) throws Exception {
        String base = "\"outbounds\":["
                + "{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}},"
                + "{\"tag\":\"direct\",\"protocol\":\"freedom\"}]";

        // Health monitor ownership and UI busy/warning decisions.
        check("health-stale-generation-none",
                Health.healthAction(false, true, 3, false)
                        == Health.HealthAction.NONE);
        check("health-stopped-none",
                Health.healthAction(true, false, 3, false)
                        == Health.HealthAction.NONE);
        check("health-scan-waits-without-claim",
                Health.healthAction(true, true, 3, true)
                        == Health.HealthAction.WAIT_SCAN);
        check("health-current-restarts",
                Health.healthAction(true, true, 3, false)
                        == Health.HealthAction.RESTART);
        check("health-below-threshold-none",
                Health.healthAction(true, true, 2, false)
                        == Health.HealthAction.NONE);
        check("connect-busy-service-connecting",
                Health.connectBusy(false, false, true));
        check("connect-busy-idle",
                !Health.connectBusy(false, false, false));
        check("next-connection-warning-killswitch",
                Health.nextConnectionWarning("killSwitch", true));
        check("next-connection-warning-lan",
                Health.nextConnectionWarning("lanShare", true));
        check("next-connection-warning-idle",
                !Health.nextConnectionWarning("killSwitch", false));
        check("next-connection-warning-other",
                !Health.nextConnectionWarning("theme", true));

        // Custom direct guards: empty mechanisms and broad matchers.
        check("dialmode-none-freedom-rejected", throwsBuild(custom(
                "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\","
                + "\"streamSettings\":{\"sockopt\":{\"dialMode\":\"none\"}}}]}")));
        check("dialmode-normal-freedom-rejected", throwsBuild(custom(
                "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\","
                + "\"streamSettings\":{\"sockopt\":{\"dialMode\":\"normal\"}}}]}")));
        check("finalmask-empty-tcp-rejected", throwsBuild(custom(
                "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\","
                + "\"streamSettings\":{\"finalMask\":{\"tcp\":[]}}}]}")));
        check("finalmask-real-entry-kept", !throwsBuild(custom(
                "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\","
                + "\"streamSettings\":{\"finalMask\":{\"tcp\":[{\"type\":\"fragment\"}]}}}]}")));
        check("split-cidr-across-rules-rejected", throwsBuild(custom(
                "{" + base + ",\"routing\":{\"rules\":["
                + "{\"ip\":[\"0.0.0.0/1\"],\"outboundTag\":\"direct\"},"
                + "{\"ip\":[\"128.0.0.0/1\"],\"outboundTag\":\"direct\"}]}}")));
        check("regexp-dot-global-rejected", throwsBuild(custom(
                "{" + base + ",\"routing\":{\"rules\":["
                + "{\"domain\":[\"regexp:.\"],\"outboundTag\":\"direct\"}]}}")));
        check("keyword-dot-global-rejected", throwsBuild(custom(
                "{" + base + ",\"routing\":{\"rules\":["
                + "{\"domain\":[\"keyword:.\"],\"outboundTag\":\"direct\"}]}}")));
        check("regexp-iran-scoped-kept", !throwsBuild(custom(
                "{" + base + ",\"routing\":{\"rules\":["
                + "{\"domain\":[\"regexp:.+\\\\.ir$\"],\"outboundTag\":\"direct\"}]}}")));
        check("network-only-direct-rejected", throwsBuild(custom(
                "{" + base + ",\"routing\":{\"rules\":["
                + "{\"network\":\"tcp,udp\",\"outboundTag\":\"direct\"}]}}")));
        check("source-catchall-direct-rejected", throwsBuild(custom(
                "{" + base + ",\"routing\":{\"rules\":["
                + "{\"source\":[\"0.0.0.0/0\"],\"outboundTag\":\"direct\"}]}}")));
        check("sourceport-all-direct-rejected", throwsBuild(custom(
                "{" + base + ",\"routing\":{\"rules\":["
                + "{\"sourcePort\":\"1-65535\",\"outboundTag\":\"direct\"}]}}")));
        check("source-scoped-direct-kept", !throwsBuild(custom(
                "{" + base + ",\"routing\":{\"rules\":["
                + "{\"source\":[\"192.168.0.0/16\"],\"outboundTag\":\"direct\"}]}}")));

        // Custom DNS: IPv4-mapped private resolver is replaced.
        String customDns = XrayConfig.build(custom(
                "{" + base + ",\"dns\":{\"servers\":["
                + "\"https://[::ffff:127.0.0.1]/dns-query\",\"1.1.1.1\"]}}"),
                new XrayConfig.Options());
        check("custom-dns-mapped-private-removed",
                !customDns.contains("::ffff:127.0.0.1")
                        && customDns.contains("1.1.1.1"));
        check("routing-mapped-loopback-private",
                Routing.isPrivateIp("::ffff:127.0.0.1"));
        check("routing-mapped-hex-loopback-private",
                Routing.isPrivateIp("::ffff:7f00:1"));
        check("routing-mapped-public-not-private",
                !Routing.isPrivateIp("::ffff:8.8.8.8"));

        // FakeDNS must be mapped on every normal inbound.
        Profile normal = prof("vless", "example.com", 443);
        normal.credential = "11111111-1111-1111-1111-111111111111";
        normal.params.put("security", "tls");
        XrayConfig.Options fakeOptions = new XrayConfig.Options();
        fakeOptions.fakeDns = true;
        fakeOptions.sniffingEnabled = false;
        fakeOptions.sniffingRouteOnly = true;
        String fakeConfig = XrayConfig.build(normal, fakeOptions);
        check("fakedns-destoverride-all-inbounds",
                count(fakeConfig, "\"fakedns\"") >= 5);
        check("fakedns-forces-sniffing",
                fakeConfig.contains("\"sniffing\":{\"enabled\":true"));
        check("fakedns-disables-route-only",
                fakeConfig.contains("\"routeOnly\":false"));

        // LAN sharing applies to custom configs with authentication.
        XrayConfig.Options lanOptions = new XrayConfig.Options();
        lanOptions.lanShare = true;
        lanOptions.proxyUser = "lan-user";
        lanOptions.proxyPass = "lan-pass";
        String lanConfig = XrayConfig.build(custom(
                "{" + base + ",\"routing\":{\"rules\":[{"
                + "\"inboundTag\":\"mixed-in\","
                + "\"domain\":[\"geosite:ir\"],"
                + "\"outboundTag\":\"direct\"}]}}"), lanOptions);
        check("custom-lan-socks-present",
                lanConfig.contains("\"tag\":\"socks-lan\"")
                        && lanConfig.contains("\"port\":10810"));
        check("custom-lan-http-present",
                lanConfig.contains("\"tag\":\"http-lan\"")
                        && lanConfig.contains("\"port\":10811"));
        check("custom-lan-authenticated",
                count(lanConfig, "\"user\":\"lan-user\"") >= 2);
        check("custom-lan-routing-tags",
                lanConfig.contains("\"socks-lan\"")
                        && lanConfig.contains("\"http-lan\""));

        // Imported inbound collisions and ranges.
        String inboundConfig = XrayConfig.build(custom(
                "{" + base + ",\"inbounds\":["
                + "{\"tag\":\"tun-in\",\"protocol\":\"tun\"},"
                + "{\"tag\":\"mixed-in\",\"protocol\":\"mixed\","
                + "\"port\":\"10808-10810\"}]}"),
                new XrayConfig.Options());
        check("custom-imported-tun-dropped",
                count(inboundConfig, "\"tag\":\"tun-in\"") == 1);
        check("custom-range-socks-not-duplicated",
                inboundConfig.contains("10808-10810")
                        && !inboundConfig.contains("\"tag\":\"socks-in\""));
        String duplicateTags = XrayConfig.build(custom(
                "{" + base + ",\"inbounds\":["
                + "{\"tag\":\"same\",\"protocol\":\"socks\",\"port\":12000},"
                + "{\"tag\":\"same\",\"protocol\":\"http\",\"port\":12001}]}"),
                new XrayConfig.Options());
        check("custom-duplicate-inbound-tags-renamed",
                count(duplicateTags, "\"tag\":\"same\"") == 1
                        && duplicateTags.contains("\"tag\":\"imported-same\""));
        // v2.45: non-proxy inbounds are dropped by whitelist, so
        // no port conflict and no unauthenticated service remains.
        check("custom-nonproxy-inbound-dropped",
                !XrayConfig.build(custom(
                        "{" + base + ",\"inbounds\":[{"
                        + "\"tag\":\"dokodemo-in\",\"protocol\":\"dokodemo-door\","
                        + "\"port\":\"10808-10810\"}]}"),
                        new XrayConfig.Options(), true)
                        .contains("dokodemo"));

        // A valid pin behind an invalid alias wins over insecure.
        String pin = "a".repeat(64);
        Profile pinned = Profile.parse(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443"
                + "?security=tls&type=tcp&insecure=1&pinSHA256=x&pcs=" + pin
                + "#pinned");
        check("pin-valid-alias-found",
                pinned != null && pin.equals(pinned.firstValidPin())
                        && pinned.hasValidPin());
        check("pin-valid-alias-connectable",
                pinned != null && "ready".equals(pinned.connectability()));
        if (pinned != null) {
            pinned.params.put("user_allow_insecure", "1");
            String xrayPinned = XrayConfig.build(
                    pinned, new XrayConfig.Options());
            check("pin-xray-emitted-no-insecure",
                    xrayPinned.contains("pinnedPeerCertSha256")
                            && xrayPinned.contains(pin)
                            && !xrayPinned.contains("allowInsecure"));
            Map<String, Object> singTls =
                    SingBoxEngine.tlsBlock(pinned, "");
            // pcs is a DER cert pin, not SPKI: sing-box must not
            // emit it as certificate_public_key_sha256, and must
            // not fall back to insecure either (v2.44B).
            check("pin-singbox-emitted-no-insecure",
                    !singTls.containsKey("certificate_public_key_sha256")
                            && !singTls.containsKey("insecure"));
        } else {
            check("pin-xray-emitted-no-insecure", false);
            check("pin-singbox-emitted-no-insecure", false);
        }
        Profile pinnedUpper = Profile.parse(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443"
                + "?security=tls&PCS=" + pin + "#pinned-upper");
        check("pin-alias-case-insensitive",
                pinnedUpper != null
                        && pin.equals(pinnedUpper.firstValidPin()));

        // Store caps are explicit at import/merge time.
        List<Profile> manualCurrent = new ArrayList<>();
        for (int i = 0; i < StoreData.MAX_PROFILES - 1; i++) {
            manualCurrent.add(cappedProfile("manual-" + i));
        }
        int manualAdded = Subscription.addManual(manualCurrent, Arrays.asList(
                cappedProfile("manual-new-1"),
                cappedProfile("manual-new-2"),
                cappedProfile("manual-new-3")));
        check("manual-import-cap-explicit",
                manualAdded == 1
                        && manualCurrent.size() == StoreData.MAX_PROFILES);

        List<Profile> mergeCurrent = new ArrayList<>();
        for (int i = 0; i < StoreData.MAX_PROFILES - 1; i++) {
            Profile old = cappedProfile("merge-old-" + i);
            old.subscriptionId = "other-subscription";
            mergeCurrent.add(old);
        }
        Subscription mergeSub = new Subscription();
        mergeSub.url = "https://example.com/subscription";
        mergeSub.id = Subscription.idForUrl(mergeSub.url);
        Subscription.MergeResult mergeResult = Subscription.merge(
                mergeCurrent, mergeSub, Arrays.asList(
                        cappedProfile("merge-new-1"),
                        cappedProfile("merge-new-2"),
                        cappedProfile("merge-new-3")), "");
        check("subscription-merge-cap-explicit",
                mergeResult.added == 1 && mergeResult.capped == 2
                        && mergeResult.profiles.size()
                                == StoreData.MAX_PROFILES);

        // Subscription URLs and redirect validation share this guard.
        check("subscription-private-ipv4-rejected",
                "private-host".equals(Subscription.validateUrl(
                        "https://192.168.1.1/sub")));
        check("subscription-loopback-rejected",
                "private-host".equals(Subscription.validateUrl(
                        "https://127.0.0.1/sub")));
        check("subscription-mapped-loopback-rejected",
                "private-host".equals(Subscription.validateUrl(
                        "https://[::ffff:127.0.0.1]/sub")));
        check("subscription-integer-loopback-rejected",
                "private-host".equals(Subscription.validateUrl(
                        "https://2130706433/sub")));
        check("subscription-172-private-rejected",
                "private-host".equals(Subscription.validateUrl(
                        "https://172.16.0.1/sub")));
        check("subscription-localhost-rejected",
                "private-host".equals(Subscription.validateUrl(
                        "https://localhost/sub")));
        check("subscription-public-https-kept",
                Subscription.validateUrl(
                        "https://example.com/sub").isEmpty());

        // Aether/Psiphon tactics cannot hide proxy keys with escapes.
        Profile aetherTactics = prof("aether", "", 0);
        aetherTactics.params.put("protocol", "masque");
        aetherTactics.params.put("psiphon_tactics",
                "{\"\\u0075pstream\\u0050roxy\":{}}");
        check("aether-tactics-unicode-escape-rejected",
                "unsupported:psiphon-tactics".equals(
                        aetherTactics.connectability()));
        Profile psiphonTactics = prof("psiphon", "", 0);
        psiphonTactics.params.put("psiphon_tactics",
                "{\"\\u0075pstream\\u0050roxy\":{}}");
        check("psiphon-tactics-unicode-escape-rejected",
                "unsupported:psiphon-tactics".equals(
                        psiphonTactics.connectability()));
        Profile aetherEndpoint = prof("aether", "", 0);
        aetherEndpoint.params.put("protocol", "masque");
        aetherEndpoint.params.put("api_address", "172.16.0.1:443");
        aetherEndpoint.params.put("dns", "172.16.0.53");
        check("aether-private-172-endpoint-rejected",
                "unsupported:aether-endpoint".equals(
                        aetherEndpoint.connectability()));

        // Inverted QR works through both camera decode paths.
        try {
            com.google.zxing.qrcode.QRCodeWriter writer =
                    new com.google.zxing.qrcode.QRCodeWriter();
            com.google.zxing.common.BitMatrix matrix = writer.encode(
                    "vless://inverted-camera",
                    com.google.zxing.BarcodeFormat.QR_CODE, 200, 200);
            int size = 400;
            byte[] frame = new byte[size * size];
            for (int y = 0; y < 200; y++) {
                for (int x = 0; x < 200; x++) {
                    frame[(y + 100) * size + x + 100] =
                            (byte) (matrix.get(x, y) ? 255 : 0);
                }
            }
            check("qr-inverted-frame-decodes",
                    "vless://inverted-camera".equals(
                            QrDecode.decodeFrame(frame, size, size)));
            check("qr-inverted-center-decodes",
                    "vless://inverted-camera".equals(
                            QrDecode.decodeCenter(frame, size, size)));
        } catch (Exception e) {
            check("qr-inverted-frame-decodes", false);
            check("qr-inverted-center-decodes", false);
        }

        // Manual VMess rename preserves security/advanced fields.
        Profile vmess = Profile.parse(
                "vmess://11111111-1111-1111-1111-111111111111@example.com:443"
                + "?security=tls&type=tcp&allowInsecure=1&alpn=h2&pcs=" + pin
                + "&ech=AAE=&finalMask=fragment&mux=1&dialMode=oob#old");
        ManualProfile.Fields fields = vmess == null
                ? null : ManualProfile.fromProfile(vmess);
        if (fields != null) fields.name = "renamed";
        Profile edited = fields == null
                ? null : ManualProfile.toEditedProfile(fields);
        check("manual-vmess-roundtrip-builds", edited != null);
        check("manual-vmess-insecure-preserved",
                edited != null && edited.insecureFlag());
        check("manual-vmess-alpn-preserved",
                edited != null && "h2".equals(edited.param("alpn")));
        check("manual-vmess-pin-preserved",
                edited != null && pin.equals(edited.firstValidPin()));
        check("manual-vmess-advanced-preserved",
                edited != null
                        && "AAE=".equals(edited.param("ech"))
                        && "fragment".equals(edited.param("finalMask"))
                        && "1".equals(edited.param("mux"))
                        && "oob".equals(edited.param("dialMode")));

        System.out.println("V230: " + passed + " PASS " + failed + " FAIL");
        if (failed > 0) System.exit(1);
    }
}
