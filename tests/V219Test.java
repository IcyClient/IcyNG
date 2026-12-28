package com.ali.icyng;

/** v2.19 chunk tests: Aether endpoint clear, scheduled update,
 *  QR hardening, StoreData schema, port validation, name sanitize. */
public class V219Test {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }

    public static void main(String[] args) {
        // Aether: protocol change clears scanned endpoint + hops
        AetherEditor.Fields f = new AetherEditor.Fields();
        f.protocol = "masque"; f.address = "162.159.198.2"; f.port = 1701;
        f.outerHop = "1.2.3.4:443"; f.innerHop = "5.6.7.8:443";
        check("aether-clear-on-protocol-change",
                AetherEditor.clearEndpointOnProtocolChange(f, "wg")
                        && f.address.isEmpty() && f.port == 0
                        && f.outerHop.isEmpty() && f.innerHop.isEmpty()
                        && "wg".equals(f.protocol));
        f.address = "9.9.9.9"; f.port = 4443;
        check("aether-same-protocol-keeps-endpoint",
                !AetherEditor.clearEndpointOnProtocolChange(f, "wg")
                        && "9.9.9.9".equals(f.address));

        // Scheduled update due logic
        check("update-manual-only", !Updater.isDue(0, 100000, 0));
        check("update-never-checked-due", Updater.isDue(0, 100000, 24));
        check("update-not-due", !Updater.isDue(100000, 100000 + 3600000, 24));
        check("update-due", Updater.isDue(100000,
                100000 + 24L * 3600000, 24));

        // QR hardening
        check("qr-null", QrDecode.decodeFrame(null, 10, 10).isEmpty());
        check("qr-bad-dims", QrDecode.decodeFrame(new byte[10], 100, 100)
                .isEmpty());
        check("qr-overflow-dims",
                QrDecode.rotate90(new byte[16], 100000, 100000).length == 0);
        check("qr-camera-nan", QrDecode.pickMainCamera(
                new float[]{Float.NaN, Float.POSITIVE_INFINITY, 4.4f}) == 2);
        check("qr-camera-null", QrDecode.pickMainCamera(null) == -1);

        // StoreData future version refused, not downgraded
        StoreData.Data fut = StoreData.decode(
                "{\"version\":99,\"profiles\":[]}");
        check("storedata-future-version", fut.futureVersion
                && fut.profiles.isEmpty());
        // Edited full fields win over stale rawLink
        String blob = "{\"version\":2,\"profiles\":[{"
                + "\"link\":\"vless://00000000-0000-0000-0000-000000000000@old.example.com:443#old\","
                + "\"name\":\"edited\",\"protocol\":\"vless\","
                + "\"address\":\"new.example.com\",\"port\":8443,"
                + "\"credential\":\"00000000-0000-0000-0000-000000000000\","
                + "\"params\":{\"encryption\":\"none\"}}]}";
        StoreData.Data d = StoreData.decode(blob);
        check("storedata-full-fields-win", d.profiles.size() == 1
                && "new.example.com".equals(d.profiles.get(0).address)
                && d.profiles.get(0).port == 8443);
        // Duplicate ids deduped + counted
        String dup = "{\"version\":2,\"profiles\":["
                + "{\"link\":\"socks5://u:p@a.example.com:1080#a\"},"
                + "{\"link\":\"socks5://u:p@a.example.com:1080#a\"}]}";
        StoreData.Data dd = StoreData.decode(dup);
        check("storedata-dedupe-counted", dd.profiles.size() == 1
                && dd.droppedRecords >= 1);

        // Port validation: collision + LAN auth
        XrayConfig.Options o = new XrayConfig.Options();
        o.socksPort = 10808; o.httpPort = 10808;
        boolean collision = false;
        try { XrayConfig.validatePorts(o); }
        catch (IllegalArgumentException e) { collision = true; }
        check("xray-port-collision", collision);
        XrayConfig.Options o2 = new XrayConfig.Options();
        o2.sniffingEnabled = false;
        String cfg = XrayConfig.build(
                Profile.parse("socks5://u:p@a.example.com:1080#a"), o2);
        check("xray-sniffing-off-obeyed",
                cfg.contains("\"sniffing\":{\"enabled\":false"));

        // Name sanitize: bidi/control stripped, capped
        String dirty = "ab\u202Ecd\u0007" + "x".repeat(300);
        String clean = Profile.sanitizeName(dirty);
        check("name-sanitize", clean.startsWith("abcd")
                && clean.length() <= 128
                && clean.indexOf('\u202E') < 0);
        // Duplicate conflicting query param: first wins + marker
        Profile p = Profile.parse(
                "vless://00000000-0000-0000-0000-000000000000@a.example.com:443"
                + "?encryption=none&encryption=mlkem#n");
        check("dup-param-first-wins", p != null
                && "none".equals(p.param("encryption"))
                && "encryption".equals(p.param("_dup_param")));

        // Iranian sites direct by default (owner): default Options carry
        // geosite:category-ir + domain:.ir + geoip:ir direct rules, and
        // they appear before the final proxy rule.
        XrayConfig.Options oIran = new XrayConfig.Options();
        check("iran-direct-default-on", oIran.iranBypass);
        String cfg2 = XrayConfig.build(
                Profile.parse("vless://00000000-0000-0000-0000-000000000000@a.example.com:443?encryption=none#n"),
                oIran);
        int irIdx = cfg2.indexOf("geosite:category-ir");
        check("iran-direct-rules-present", irIdx >= 0
                && cfg2.contains("domain:.ir")
                && cfg2.contains("geoip:ir"));
        check("iran-direct-before-final-proxy",
                irIdx >= 0 && irIdx < cfg2.lastIndexOf("\"outboundTag\":\"proxy\""));
        // RFC 7748 Alice vector + length/all-zero guards
        byte[] alicePriv = hexBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        check("x25519-rfc7748-alice",
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
                .equals(hexString(X25519.fromPrivate(alicePriv).publicKey)));
        boolean threw = false;
        try { X25519.scalarMult(new byte[31], new byte[32]); }
        catch (IllegalArgumentException e) { threw = true; }
        check("x25519-short-scalar-rejected", threw);
        threw = false;
        try { X25519.scalarMult(alicePriv, new byte[32]); }
        catch (IllegalArgumentException e) { threw = true; }
        check("x25519-all-zero-u-rejected", threw);

        check("tun-mtu-default-1400", new XrayConfig.Options().mtu == 1400);

        // Handshake combo auto-corrected (owner screenshot error)
        AetherEditor.Fields hf = new AetherEditor.Fields();
        hf.handshakePsiphon = true; hf.protocol = "wg";
        hf.transport = "h2"; hf.psiphon = "reverse"; hf.ipVersion = "v6";
        check("handshake-combo-normalized",
                AetherEditor.normalizeHandshakeCombo(hf)
                && hf.protocol.equals("masque") && hf.transport.equals("h3")
                && hf.psiphon.equals("chain") && hf.ipVersion.equals("both"));
        AetherEditor.Fields hf2 = new AetherEditor.Fields();
        hf2.handshakePsiphon = false; hf2.protocol = "wg";
        check("handshake-off-untouched",
                !AetherEditor.normalizeHandshakeCombo(hf2)
                && hf2.protocol.equals("wg"));

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }

    static byte[] hexBytes(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++)
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return out;
    }
    static String hexString(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
