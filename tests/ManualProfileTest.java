package com.ali.icyng;

/** Manual editor field-by-field links must round-trip through Profile. */
public final class ManualProfileTest {
    static int passed, failed;
    static void ok(String name, boolean cond) {
        if (cond) passed++; else { failed++; System.out.println("FAIL " + name); }
    }
    static ManualProfile.Fields base(String proto) {
        ManualProfile.Fields f = new ManualProfile.Fields();
        f.protocol = proto; f.name = "Test " + proto;
        f.address = "example.com"; f.port = "443";
        return f;
    }
    static Profile roundTrip(String name, ManualProfile.Fields f) {
        String link = ManualProfile.build(f);
        ok(name + " link built", link != null && !link.isEmpty());
        Profile p = Profile.parse(link);
        ok(name + " parses", p != null);
        if (p != null) {
            ok(name + " protocol", f.protocol.equals(p.protocol)
                    || ("shadowsocks".equals(f.protocol) && "shadowsocks".equals(p.protocol)));
            ok(name + " connectable", p.isConnectable());
        }
        return p;
    }
    public static void main(String[] args) {
        String uuid = "11111111-2222-3333-4444-555555555555";
        ManualProfile.Fields vmess = base("vmess");
        vmess.uuid = uuid; vmess.encryption = "auto";
        vmess.transport = "ws"; vmess.security = "tls";
        vmess.sni = "example.com"; vmess.host = "example.com"; vmess.path = "/ws";
        Profile p = roundTrip("vmess", vmess);
        ok("vmess uuid", p != null && uuid.equals(p.credential));
        ok("vmess ws", p != null && "ws".equals(p.param("type")));

        ManualProfile.Fields vless = base("vless");
        vless.uuid = uuid; vless.flow = "xtls-rprx-vision";
        vless.encryption = "none"; vless.transport = "tcp";
        vless.security = "reality"; vless.sni = "example.com";
        vless.fingerprint = "chrome";
        vless.publicKeyReality = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        vless.shortId = "0123abcd";
        p = roundTrip("vless-reality", vless);
        ok("vless flow", p != null && "xtls-rprx-vision".equals(p.param("flow")));
        ok("vless reality", p != null && "reality".equals(p.param("security")));

        ManualProfile.Fields ss = base("shadowsocks");
        ss.method = "aes-256-gcm"; ss.password = "s3cret-synthetic";
        p = roundTrip("ss", ss);
        ok("ss method", p != null && p.rawLink.contains("aes-256-gcm") || p != null && "aes-256-gcm".equals(p.param("method")));

        ManualProfile.Fields socks = base("socks");
        socks.port = "1080"; socks.username = "user1"; socks.password = "pass1";
        roundTrip("socks", socks);

        ManualProfile.Fields http = base("http");
        http.port = "8080"; http.username = "user1"; http.password = "pass1";
        http.security = "tls";
        roundTrip("http", http);

        ManualProfile.Fields trojan = base("trojan");
        trojan.password = "s3cret-synthetic"; trojan.transport = "ws";
        trojan.security = "tls"; trojan.sni = "example.com"; trojan.path = "/tj";
        roundTrip("trojan", trojan);

        ManualProfile.Fields hy2 = base("hysteria2");
        hy2.password = "s3cret-synthetic"; hy2.sni = "example.com";
        hy2.obfs = "salamander"; hy2.obfsPassword = "obfs-pass";
        hy2.pinSha256 = "AA:BB:CC";
        p = roundTrip("hy2", hy2);
        ok("hy2 obfs kept", p != null && p.rawLink.contains("salamander"));

        ManualProfile.Fields wg = base("wireguard");
        wg.port = "51820";
        wg.privateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        wg.publicKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        wg.localAddress = "10.0.0.2/32"; wg.mtu = "1280";
        roundTrip("wireguard", wg);

        ManualProfile.Fields masque = base("masque");
        masque.sni = "example.com";
        roundTrip("masque", masque);

        // Validation failures
        ManualProfile.Fields bad = base("vless");
        ok("vless needs uuid", !ManualProfile.validate(bad).isEmpty());
        bad = base("wireguard"); bad.privateKey = "x";
        ok("wg needs public key", !ManualProfile.validate(bad).isEmpty());
        bad = base("shadowsocks"); bad.password = "x";
        ok("ss needs method", !ManualProfile.validate(bad).isEmpty());
        bad = base("dnst");
        ok("dnst unsupported", !ManualProfile.isSupported("dnst")
                && !ManualProfile.validate(bad).isEmpty());
        bad = base("vless"); bad.uuid = uuid; bad.port = "0";
        ok("bad port rejected", !ManualProfile.validate(bad).isEmpty());

        // ---- Edit every config in-app: fromProfile -> change -> save
        String[][] links = {
            {"vless", "vless://" + uuid + "@example.com:443?encryption=none&type=ws&security=tls&sni=example.com&path=%2Fws&custom=keepme#SubVLESS"},
            {"vmess", null},
            {"trojan", "trojan://s3cret-synthetic@example.com:443?type=ws&security=tls&sni=example.com#SubTrojan"},
            {"shadowsocks", null},
            {"socks", "socks://user1:pass1@example.com:1080#SubSocks"},
            {"http", "http://user1:pass1@example.com:8080?security=tls#SubHttp"},
            {"hysteria2", "hysteria2://s3cret-synthetic@example.com:443?sni=example.com&obfs=salamander&obfs-password=obfs-pass#SubHY2"},
            {"wireguard", null},
            {"masque", "masque://example.com:443?sni=chatgpt.com#SubMasque"},
            {"tuic", "tuic://" + uuid + "@example.com:443?password=s3cret-synthetic&congestion_control=bbr#SubTuic"},
            {"naive", "naive+https://user1:pass1@example.com:443#SubNaive"},
            {"anytls", "anytls://s3cret-synthetic@example.com:443?sni=example.com#SubAny"},
            {"shadowtls", "shadowtls://s3cret-synthetic@example.com:443?version=3&ss_method=aes-256-gcm&ss_password=s3cret-synthetic&ss_server=example.com&ss_port=8388#SubShadow"},
            {"psiphon", "psiphon://example.com:443?region=US#SubPsi"},
        };
        // fill vmess/ss/wg from builders above
        links[1][1] = ManualProfile.build(vmess);
        links[3][1] = ManualProfile.build(ss);
        links[7][1] = ManualProfile.build(wg);
        for (String[] row : links) {
            Profile orig = Profile.parse(row[1]);
            ok("edit " + row[0] + " parses", orig != null);
            if (orig == null) continue;
            orig.manual = false;
            orig.subscriptionId = "sub-1";
            ManualProfile.Fields ef = ManualProfile.fromProfile(orig);
            ef.name = "Edited " + row[0];
            ef.address = "edited.example.com";
            ef.port = "8443";
            Profile edited = ManualProfile.toEditedProfile(ef);
            ok("edit " + row[0] + " saves", edited != null);
            if (edited != null) {
                ok("edit " + row[0] + " name", edited.name.equals("Edited " + row[0]));
                ok("edit " + row[0] + " address", edited.address.equals("edited.example.com"));
                ok("edit " + row[0] + " port", edited.port == 8443);
                ok("edit " + row[0] + " detached manual",
                        edited.manual && edited.subscriptionId.isEmpty());
                ok("edit " + row[0] + " ping reset", edited.pingMs == -2);
            }
        }
        // Unknown/extra parameter is editable and preserved, not dropped
        Profile orig = Profile.parse(links[0][1]);
        ManualProfile.Fields ef = ManualProfile.fromProfile(orig);
        ok("edit extra param shown", "keepme".equals(ef.extraParams.get("custom")));
        ef.extraParams.put("custom", "changed");
        Profile edited = ManualProfile.toEditedProfile(ef);
        ok("edit extra param applied",
                edited != null && "changed".equals(edited.param("custom")));
        ok("edit structured sni kept",
                edited != null && "example.com".equals(edited.param("sni")));

        // Advanced PattNG fields round-trip + apply in Xray config
        Profile advOrig = Profile.parse(links[0][1]);
        ManualProfile.Fields af = ManualProfile.fromProfile(advOrig);
        af.mux = "8";
        af.finalMask = "{\"tcp\":[{\"type\":\"fragment\",\"settings\":{}}]}";
        af.dialMode = "Decoy222.auto.chatgpt.com";
        af.decoySni = "chatgpt.com";
        af.tcpUserTimeout = "10000";
        af.browserDialer = "1";
        af.targetStrategy = "UseIP";
        af.allowInsecure = "0";
        af.alpn = "h2,http/1.1";
        af.cipherSuites = "TLS_AES_128_GCM_SHA256";
        af.curvePreferences = "X25519,P256";
        af.sessionResumption = "1";
        af.ech = "synthetic-ech-list";
        af.verifyName = "example.com";
        af.certFingerprint = "AA:BB:CC";
        af.spiderX = "/spider";
        af.pqv = "synthetic-pqv";
        af.mode = "auto";
        af.serviceName = "svc";
        af.headerType = "none";
        Profile advEdited = ManualProfile.toEditedProfile(af);
        ok("advanced saves", advEdited != null);
        if (advEdited != null) {
            ManualProfile.Fields back = ManualProfile.fromProfile(advEdited);
            ok("advanced mux round-trip", "8".equals(back.mux));
            ok("advanced dialMode round-trip",
                    "Decoy222.auto.chatgpt.com".equals(back.dialMode));
            ok("advanced alpn round-trip", "h2,http/1.1".equals(back.alpn));
            ok("advanced ech round-trip", "synthetic-ech-list".equals(back.ech));
            ok("advanced cert round-trip", "AA:BB:CC".equals(back.certFingerprint));
            String cfg = XrayConfig.build(advEdited, new XrayConfig.Options());
            ok("advanced mux applied", cfg.contains("\"mux\""));
            ok("advanced tcpUserTimeout applied", cfg.contains("tcpUserTimeout"));
            ok("advanced targetStrategy applied", cfg.contains("UseIP"));
            ok("advanced curve applied", cfg.contains("curvePreferences"));
            ok("advanced session applied", cfg.contains("enableSessionResumption"));
            ok("advanced verify applied", cfg.contains("verifyPeerCertByName"));
            ok("advanced finalMask applied", cfg.contains("finalmask"));
        }
        // Only last ping kind displayed
        Profile pingP = Profile.parse(links[0][1]);
        pingP.pingMs = 500; pingP.tcpPingMs = 40; pingP.lastPingKind = "tcp";
        ok("ping shows tcp last", pingP.displayedPingMs() == 40
                && "tcp".equals(pingP.displayedPingKind()));
        pingP.lastPingKind = "real";
        ok("ping shows real last", pingP.displayedPingMs() == 500);
        pingP.tcpPingMs = -1; pingP.lastPingKind = "tcp";
        ok("ping failed -1", pingP.displayedPingMs() == -1);

                // Transport/security field matrix.
        ok("matrix-ws-tls", ManualProfile.visibleFields("vless", "ws",
                "tls").contains("host")
                && ManualProfile.visibleFields("vless", "ws", "tls")
                .contains("sni")
                && !ManualProfile.visibleFields("vless", "ws", "tls")
                .contains("serviceName"));
        ok("matrix-grpc-reality", ManualProfile.visibleFields("vless",
                "grpc", "reality").contains("serviceName")
                && ManualProfile.visibleFields("vless", "grpc", "reality")
                .contains("publicKeyReality")
                && ManualProfile.visibleFields("vless", "grpc", "reality")
                .contains("spiderX")
                && !ManualProfile.visibleFields("vless", "grpc", "reality")
                .contains("host"));
        ok("matrix-tcp-none", ManualProfile.visibleFields("trojan", "tcp",
                "none").contains("headerType")
                && !ManualProfile.visibleFields("trojan", "tcp", "none")
                .contains("sni"));
        ok("matrix-xhttp", ManualProfile.visibleFields("vless", "xhttp",
                "tls").contains("mode")
                && ManualProfile.visibleFields("vless", "xhttp", "tls")
                .contains("path"));
        ok("matrix-wg-no-advanced", ManualProfile.visibleFields(
                "wireguard", "tcp", "tls").isEmpty());
        ok("matrix-vmess-alterid", ManualProfile.visibleFields("vmess",
                "tcp", "none").contains("alterId")
                && !ManualProfile.visibleFields("vless", "tcp", "none")
                .contains("alterId"));
        System.out.println("ManualProfileTest: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
