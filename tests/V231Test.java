package com.ali.icyng;

import java.util.*;

public class V231Test {
    static int passed = 0, failed = 0;
    static void check(String name, boolean c) {
        if (c) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }
    static Profile prof(String proto, String addr, int port) {
        Profile p = new Profile();
        p.protocol = proto; p.address = addr; p.port = port; p.name = proto;
        p.id = p.computeId();
        return p;
    }
    static Profile custom(String raw) {
        Profile p = prof("custom", "", 0);
        p.params.put("rawConfig", raw);
        return p;
    }
    static boolean throwsBuild(Profile p) {
        try { XrayConfig.build(p, new XrayConfig.Options()); return false; }
        catch (IllegalArgumentException e) { return true; }
    }
    static final String OBS = "\"outbounds\":["
        + "{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{"
        + "\"address\":\"example.com\",\"port\":443,"
        + "\"id\":\"11111111-1111-1111-1111-111111111111\","
        + "\"encryption\":\"none\"}},"
        + "{\"tag\":\"direct\",\"protocol\":\"freedom\"}]";

    public static void main(String[] args) {
        // 1. balancer fallbackTag -> freedom rejected
        check("fallback-direct-rejected", throwsBuild(custom(
            "{" + OBS + ",\"routing\":{\"balancers\":[{\"tag\":\"pool\","
            + "\"selector\":[\"proxy\"],\"fallbackTag\":\"direct\"}],"
            + "\"rules\":[{\"type\":\"field\",\"balancerTag\":\"pool\"}]}}")));
        // 2. four /2 split CIDR rejected
        StringBuilder rules = new StringBuilder();
        for (String cidr : new String[]{"0.0.0.0/2","64.0.0.0/2",
                "128.0.0.0/2","192.0.0.0/2"}) {
            if (rules.length() > 0) rules.append(",");
            rules.append("{\"type\":\"field\",\"ip\":[\"").append(cidr)
                 .append("\"],\"outboundTag\":\"direct\"}");
        }
        check("split-cidr-2-rejected", throwsBuild(custom(
            "{" + OBS + ",\"routing\":{\"rules\":[" + rules + "]}}")));
        // scoped CIDR still allowed
        check("scoped-cidr-allowed", !throwsBuild(custom(
            "{" + OBS + ",\"routing\":{\"rules\":[{\"type\":\"field\","
            + "\"ip\":[\"10.0.0.0/8\"],\"outboundTag\":\"direct\"}]}}")));
        // 3. global matcher values
        check("localport-all-rejected", throwsBuild(custom(
            "{" + OBS + ",\"routing\":{\"rules\":[{\"type\":\"field\","
            + "\"localPort\":\"1-65535\",\"outboundTag\":\"direct\"}]}}")));
        check("localip-all-rejected", throwsBuild(custom(
            "{" + OBS + ",\"routing\":{\"rules\":[{\"type\":\"field\","
            + "\"localIP\":[\"0.0.0.0/0\"],\"outboundTag\":\"direct\"}]}}")));
        check("web-protocols-rejected", throwsBuild(custom(
            "{" + OBS + ",\"routing\":{\"rules\":[{\"type\":\"field\","
            + "\"protocol\":[\"http\",\"tls\",\"quic\"],"
            + "\"outboundTag\":\"direct\"}]}}")));
        check("scoped-localport-allowed", !throwsBuild(custom(
            "{" + OBS + ",\"routing\":{\"rules\":[{\"type\":\"field\","
            + "\"localPort\":\"12345\",\"outboundTag\":\"direct\"}]}}")));
        // 4. custom DNS upstream rule is first, before iran direct
        String out = XrayConfig.build(custom("{" + OBS + "}"),
                new XrayConfig.Options());
        int dnsAt = out.indexOf("dns-in");
        int iranAt = out.indexOf("geoip:ir");
        check("custom-dns-upstream-first", dnsAt >= 0
                && (iranAt < 0 || dnsAt < iranAt));
        // 5. balancer excludes custom + detour applied
        Profile main = prof("vless", "example.com", 443);
        main.credential = "11111111-1111-1111-1111-111111111111";
        Profile cust = custom("{" + OBS + "}");
        cust.id = "cust1";
        XrayConfig.Options bo = new XrayConfig.Options();
        bo.balancerStrategy = "leastPing";
        bo.pool = Arrays.asList(main, cust);
        String bout = XrayConfig.build(main, bo);
        check("balancer-excludes-custom", !bout.contains("proxy-1"));
        Profile det = prof("vless", "example.com", 443);
        det.credential = main.credential;
        det.params.put("detour_protocol", "socks");
        det.params.put("detour_address", "hop.example.com");
        det.params.put("detour_port", "1080");
        det.id = det.computeId();
        XrayConfig.Options bo2 = new XrayConfig.Options();
        bo2.balancerStrategy = "leastPing";
        Profile other = prof("vless", "other.example.com", 443);
        other.credential = main.credential;
        bo2.pool = Arrays.asList(det, other);
        String bout2 = XrayConfig.build(det, bo2);
        check("balancer-detour-applied", bout2.contains("hop.example.com")
                && bout2.contains("dialerProxy"));
        // 6. WG second peer from .conf
        String wgPriv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        String conf = "[Interface]\nPrivateKey=" + wgPriv
            + "\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=" + wgPriv
            + "\nEndpoint=one.example.com:51820\nAllowedIPs=0.0.0.0/0\n"
            + "[Peer]\nPublicKey=" + wgPriv
            + "\nEndpoint=two.example.com:51820\nAllowedIPs=10.2.0.0/24\n"
            + "PresharedKey=" + wgPriv + "\nPersistentKeepalive=25\n";
        List<Profile> wg = Profile.parseImport(conf);
        String wgOut = wg.isEmpty() ? ""
                : XrayConfig.build(wg.get(0), new XrayConfig.Options());
        check("wg-second-peer", wgOut.contains("two.example.com")
                && wgOut.contains("10.2.0.0/24")
                && wgOut.contains("\"keepAlive\":25"));
        // 7. aether/psiphon addrless round-trip + unknown protocol
        StoreData.Data d = new StoreData.Data();
        d.profiles.addAll(Profile.parseImport("aether://?protocol=masque#AE"));
        d.profiles.addAll(Profile.parseImport("psiphon://?region=DE#P"));
        StoreData.Data back = StoreData.decode(StoreData.encode(d));
        check("addrless-roundtrip", back.profiles.size() == 2
                && back.droppedRecords == 0);
        Profile evil = prof("evilproto", "example.com", 443);
        check("unknown-protocol-unsupported",
                "unsupported:protocol".equals(evil.connectability()));
        // 8. SSRF localhost. / hex
        check("localhost-dot-rejected",
                !"".equals(Subscription.validateUrl("https://localhost./sub")));
        check("sub-localhost-dot-rejected",
                !"".equals(Subscription.validateUrl("https://a.localhost./sub")));
        check("hex-ip-rejected",
                !"".equals(Subscription.validateUrl("https://0x7f000001/sub")));
        check("public-url-ok",
                "".equals(Subscription.validateUrl("https://example.com/sub")));
        // 9. caps free + merge
        List<Profile> full = new ArrayList<>();
        for (int i = 0; i < StoreData.MAX_PROFILES; i++) {
            Profile p = prof("vless", "h" + i + ".example", 443);
            p.id = "id" + i; full.add(p);
        }
        Profile extra = prof("vless", "extra.example", 443);
        extra.id = "extra";
        FreeConfigs.AddResult ar = FreeConfigs.addChosen(
                new ArrayList<>(full), Arrays.asList(extra));
        check("free-cap", ar.added == 0 && ar.capped == 1);
        Organize.MergeResult mr = Organize.mergeImport(full,
                Arrays.asList(extra));
        check("merge-cap", mr.added == 0 && mr.capped == 1
                && mr.profiles.size() == StoreData.MAX_PROFILES);
        // 10. import base64 + BOM
        String link = "vless://11111111-1111-1111-1111-111111111111"
                + "@example.com:443?security=tls#X";
        String b64 = B64.encode(link.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        check("import-base64", Profile.parseImport(b64).size() == 1);
        check("decode-bom-base64",
                Profile.parseImport(Profile.decodeSubscription(
                        "\uFEFF" + b64)).size() == 1);
        // 11. routing rule validate at decode
        Map<String, Object> rm = new LinkedHashMap<>();
        rm.put("action", "direct");
        rm.put("domains", Arrays.asList("regexp:["));
        rm.put("ips", Arrays.asList("10.0.0.0/33"));
        rm.put("ports", "abc");
        Routing.Rule rule = Routing.Rule.fromMap(rm);
        check("bad-rule-disabled", !rule.enabled && rule.dropped > 0);
        // 12. SS dialMode, mux garbage, fragment=0
        List<Profile> ss = Profile.parseImport(
                "ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?dialMode=oob.1#S");
        String ssOut = ss.isEmpty() ? "" : XrayConfig.build(ss.get(0),
                new XrayConfig.Options());
        check("ss-dialmode-kept", ssOut.contains("dialMode"));
        Profile muxP = prof("vless", "example.com", 443);
        muxP.credential = main.credential;
        muxP.params.put("mux", "garbage");
        check("mux-garbage-off", !XrayConfig.build(muxP,
                new XrayConfig.Options()).contains("\"mux\""));
        Profile fragP = prof("vless", "example.com", 443);
        fragP.credential = main.credential;
        fragP.params.put("security", "tls");
        fragP.params.put("fragment", "0");
        check("fragment-zero-off", AntiDpi.fromProfile(fragP).validate()
                .isEmpty() && !AntiDpi.fromProfile(fragP).fragmentEnabled);
        // 13. aether insecure+pin ready
        List<Profile> ae = Profile.parseImport(
                "aether://?protocol=masque&insecure=1&pinSHA256="
                + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#AE");
        check("aether-pin-ready", !ae.isEmpty()
                && "unsupported:pin-unsupported".equals(ae.get(0).connectability())); // v2.36: pin not applied by engine
        // 14. sing-box pin import + hex->base64 emit + shadowtls detour
        String sbJson = "{\"outbounds\":[{\"type\":\"tuic\",\"tag\":\"proxy\","
            + "\"server\":\"example.com\",\"server_port\":443,"
            + "\"uuid\":\"11111111-1111-1111-1111-111111111111\","
            + "\"password\":\"pw\",\"tls\":{\"enabled\":true,"
            + "\"insecure\":true,\"certificate_public_key_sha256\":[\""
            + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            + "\"]}}]}";
        List<Profile> tuic = Profile.parseImport(sbJson);
        check("singbox-pin-imported", !tuic.isEmpty()
                && tuic.get(0).hasValidPin());
        String sbOut = tuic.isEmpty() ? ""
                : SingBoxEngine.buildConfig(tuic.get(0));
        check("singbox-pin-base64", !sbOut.contains("aaaa")
                && sbOut.contains("certificate_public_key_sha256"));
        List<Profile> st = Profile.parseImport(
                "shadowtls://pw@example.com:443?ss_password=ssp"
                + "&ss_method=aes-128-gcm&detour_protocol=socks"
                + "&detour_address=hop.example.com&detour_port=1080#ST");
        boolean stThrows = false;
        if (!st.isEmpty()) {
            try { SingBoxEngine.buildConfig(st.get(0)); }
            catch (IllegalArgumentException e) { stThrows = true; }
        }
        check("shadowtls-detour-explicit", st.isEmpty() || stThrows
                || !"ready".equals(st.get(0).connectability()));
        // 15. subscription headers sanitize + support private
        Subscription sub = new Subscription();
        Map<String, String> h = new HashMap<>();
        h.put("profile-title", "base64:" + B64.encode(
                "T\u202Eevil".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        h.put("support-url", "https://127.0.0.1/admin");
        sub.applyHeaders(h);
        check("title-bidi-stripped", !sub.title.contains("\u202E"));
        check("support-private-rejected", sub.supportUrl.isEmpty());
        // 16. free unknown source = none
        check("free-unknown-source-none",
                FreeConfigs.enabledSources("unknown-src").isEmpty());
        check("free-default-source",
                !FreeConfigs.enabledSources("").isEmpty());
        // 17. manual kcp + socks pass-only + http sni
        ManualProfile.Fields f = new ManualProfile.Fields();
        f.protocol = "vless"; f.address = "example.com"; f.port = "443";
        f.uuid = main.credential; f.transport = "kcp";
        check("manual-kcp-ok", ManualProfile.validate(f).isEmpty());
        ManualProfile.Fields sf = new ManualProfile.Fields();
        sf.protocol = "socks"; sf.address = "example.com"; sf.port = "1080";
        sf.password = "secret";
        check("manual-socks-pass-kept",
                ManualProfile.build(sf).contains("secret"));
        ManualProfile.Fields hf = new ManualProfile.Fields();
        hf.protocol = "http"; hf.address = "example.com"; hf.port = "8443";
        hf.security = "tls"; hf.sni = "sni.example.com";
        check("manual-http-sni-kept",
                ManualProfile.build(hf).contains("sni.example.com"));
        // 18. reality password re-import
        Profile rp = prof("vless", "example.com", 443);
        rp.credential = main.credential;
        rp.params.put("security", "reality");
        rp.params.put("pbk", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        rp.params.put("sid", "ab");
        String rOut = "{\"outbounds\":[{\"tag\":\"proxy\","
            + "\"protocol\":\"vless\",\"settings\":{\"address\":"
            + "\"example.com\",\"port\":443,\"id\":\""
            + main.credential + "\",\"encryption\":\"none\"},"
            + "\"streamSettings\":{\"security\":\"reality\","
            + "\"realitySettings\":{\"serverName\":\"example.com\","
            + "\"password\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\","
            + "\"shortId\":\"ab\"}}}]}";
        List<Profile> rBack = Profile.parseImport(rOut);
        check("reality-password-roundtrip", !rBack.isEmpty()
                && !rBack.get(0).param("pbk").isEmpty());

        System.out.println("V231: " + passed + " PASS " + failed + " FAIL");
        if (failed > 0) System.exit(1);
    }
}
