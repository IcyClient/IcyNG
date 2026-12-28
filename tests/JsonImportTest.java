package com.ali.icyng;

import java.util.List;

/** Row 36 complete Xray/sing-box JSON import tests. Synthetic only. */
public class JsonImportTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }

    static Profile find(List<Profile> list, String proto) {
        for (Profile p : list) if (proto.equals(p.protocol)) return p;
        return null;
    }

    public static void main(String[] args) {
        // --- dangerous outbounds rejected and counted, never profiles ---
        String dangerous = "{\"outbounds\":["
                + "{\"type\":\"direct\",\"tag\":\"direct\"},"
                + "{\"type\":\"block\",\"tag\":\"block\"},"
                + "{\"type\":\"dns\",\"tag\":\"dns\"},"
                + "{\"type\":\"selector\",\"tag\":\"sel\",\"outbounds\":[\"direct\"]},"
                + "{\"type\":\"urltest\",\"tag\":\"auto\",\"outbounds\":[\"direct\"]},"
                + "{\"protocol\":\"freedom\",\"tag\":\"f\"},"
                + "{\"protocol\":\"blackhole\",\"tag\":\"b\"},"
                + "{\"protocol\":\"loopback\",\"tag\":\"l\"},"
                + "{\"type\":\"mieru\",\"tag\":\"m\",\"server\":\"example.com\",\"server_port\":443},"
                + "{\"type\":\"juicity\",\"tag\":\"j\",\"server\":\"example.com\",\"server_port\":443},"
                + "{\"type\":\"hysteria\",\"tag\":\"hy1\",\"server\":\"example.com\",\"server_port\":443},"
                + "{\"type\":\"tuic\",\"tag\":\"broken\",\"server\":\"example.com\"}"
                + "]}";
        Profile.ImportReport rep = Profile.parseJsonImportReport(dangerous);
        check("dangerous none imported", rep.profiles.isEmpty());
        check("dangerous counted", rep.rejectedDangerous == 8);
        check("unsupported fork counted", rep.rejectedUnsupported == 3);
        check("invalid counted", rep.rejectedInvalid == 1);

        // --- Xray flat settings shape (current core line) ---
        String flat = "{\"outbounds\":["
                + "{\"protocol\":\"vless\",\"tag\":\"fv\",\"settings\":{"
                + "\"address\":\"example.com\",\"port\":443,"
                + "\"id\":\"11111111-2222-3333-4444-555555555555\","
                + "\"flow\":\"xtls-rprx-vision\",\"encryption\":\"none\"},"
                + "\"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\","
                + "\"realitySettings\":{\"serverName\":\"example.com\","
                + "\"publicKey\":\"syntheticPublicKey\",\"shortId\":\"abcd\","
                + "\"spiderX\":\"/sp\",\"mldsa65Verify\":\"syntheticPqv\"}}},"
                + "{\"protocol\":\"shadowsocks\",\"tag\":\"fs\",\"settings\":{"
                + "\"address\":\"example.net\",\"port\":8388,"
                + "\"method\":\"2022-blake3-aes-128-gcm\","
                + "\"password\":\"AAAAAAAAAAAAAAAAAAAAAA==\",\"uot\":true}},"
                + "{\"protocol\":\"socks\",\"tag\":\"fk\",\"settings\":{"
                + "\"address\":\"example.org\",\"port\":1080,"
                + "\"user\":\"synthetic-user\",\"pass\":\"synthetic-pass\"}}"
                + "]}";
        List<Profile> flatImported = Profile.parseImport(flat);
        check("xray flat import count", flatImported.size() == 3);
        Profile fv = find(flatImported, "vless");
        check("xray flat vless reality fields", fv != null && fv.isConnectable()
                && "syntheticPublicKey".equals(fv.param("pbk"))
                && "/sp".equals(fv.param("spx"))
                && "syntheticPqv".equals(fv.param("pqv")));
        Profile fs = find(flatImported, "shadowsocks");
        check("xray flat ss uot", fs != null
                && "1".equals(fs.param("udp-over-tcp")));
        check("xray flat config builds", fv != null
                && MiniJson.parseObject(XrayConfig.build(
                        fv, new XrayConfig.Options())) != null);

        // --- Xray hysteria v2 with salamander + port hopping + pin ---
        String hy2 = "{\"outbounds\":[{"
                + "\"protocol\":\"hysteria\",\"tag\":\"hy\",\"settings\":{"
                + "\"version\":2,\"address\":\"example.com\",\"port\":443},"
                + "\"streamSettings\":{\"network\":\"hysteria\",\"security\":\"tls\","
                + "\"hysteriaSettings\":{\"version\":2,\"auth\":\"synthetic-pass\"},"
                + "\"tlsSettings\":{\"serverName\":\"example.com\","
                + "\"pinnedPeerCertSha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"},"
                + "\"finalmask\":{\"udp\":[{\"type\":\"salamander\",\"settings\":{"
                + "\"password\":\"synthetic-obfs\"}}],"
                + "\"quicParams\":{\"udpHop\":{\"ports\":\"20000-30000\",\"interval\":30},"
                + "\"brutalUp\":\"100 mbps\",\"brutalDown\":\"200 mbps\"}}}}]}";
        List<Profile> hyImported = Profile.parseImport(hy2);
        Profile hy = find(hyImported, "hysteria2");
        check("xray hysteria2 import", hy != null && hy.isConnectable()
                && "synthetic-pass".equals(hy.credential)
                && "salamander".equals(hy.param("obfs"))
                && "20000-30000".equals(hy.param("mport"))
                && "100".equals(hy.param("upmbps")));
        String hyCfg = hy == null ? ""
                : XrayConfig.build(hy, new XrayConfig.Options());
        check("xray hysteria2 round-trip config",
                hyCfg.contains("\"protocol\":\"hysteria\"")
                        && hyCfg.contains("salamander")
                        && hyCfg.contains("pinnedPeerCertSha256")
                        && MiniJson.parseObject(hyCfg) != null);

        // --- Xray wireguard full fields ---
        String wgKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        String wg = "{\"outbounds\":[{\"protocol\":\"wireguard\",\"tag\":\"wg\","
                + "\"settings\":{\"secretKey\":\"" + wgKey + "\","
                + "\"address\":[\"172.16.0.2/32\",\"fd00::2/128\"],\"mtu\":1280,"
                + "\"reserved\":[1,2,3],\"peers\":[{\"publicKey\":\"" + wgKey + "\","
                + "\"preSharedKey\":\"" + wgKey + "\","
                + "\"endpoint\":\"example.com:2408\",\"keepAlive\":25,"
                + "\"allowedIPs\":[\"0.0.0.0/0\",\"::/0\"]}]}}]}";
        Profile wgp = find(Profile.parseImport(wg), "wireguard");
        check("xray wireguard import", wgp != null
                && "172.16.0.2/32,fd00::2/128".equals(wgp.param("address"))
                && "1,2,3".equals(wgp.param("reserved"))
                && "1280".equals(wgp.param("mtu"))
                && !wgp.param("presharedKey").isEmpty());

        // --- sing-box wireguard endpoint shape ---
        String sbWg = "{\"endpoints\":[{\"type\":\"wireguard\",\"tag\":\"wg-ep\","
                + "\"mtu\":1280,\"address\":[\"172.16.0.2/32\"],"
                + "\"private_key\":\"" + wgKey + "\",\"peers\":[{"
                + "\"address\":\"example.com\",\"port\":2408,"
                + "\"public_key\":\"" + wgKey + "\","
                + "\"pre_shared_key\":\"" + wgKey + "\","
                + "\"allowed_ips\":[\"0.0.0.0/0\"],\"reserved\":[4,5,6]}]}]}";
        Profile sbWgp = find(Profile.parseImport(sbWg), "wireguard");
        check("sing-box wg endpoint import", sbWgp != null
                && "example.com".equals(sbWgp.address) && sbWgp.port == 2408
                && "4,5,6".equals(sbWgp.param("reserved")));

        // --- sing-box hysteria2 port hopping / rates ---
        String sbHy = "{\"outbounds\":[{\"type\":\"hysteria2\",\"tag\":\"h\","
                + "\"server\":\"example.com\",\"server_port\":443,"
                + "\"server_ports\":[\"20000:30000\"],\"hop_interval\":\"30s\","
                + "\"up_mbps\":100,\"down_mbps\":200,\"password\":\"synthetic-pass\","
                + "\"obfs\":{\"type\":\"salamander\",\"password\":\"synthetic-obfs\"},"
                + "\"tls\":{\"enabled\":true,\"server_name\":\"example.com\"}}]}";
        Profile sbHyp = find(Profile.parseImport(sbHy), "hysteria2");
        check("sing-box hy2 hopping import", sbHyp != null
                && "20000:30000".equals(sbHyp.param("mport"))
                && "100".equals(sbHyp.param("upmbps")));

        // --- detour chain folded, hop not listed twice ---
        String detour = "{\"outbounds\":["
                + "{\"type\":\"vless\",\"tag\":\"main\",\"server\":\"example.com\","
                + "\"server_port\":443,\"uuid\":\"11111111-2222-3333-4444-555555555555\","
                + "\"detour\":\"hop\",\"tls\":{\"enabled\":true,"
                + "\"server_name\":\"example.com\"}},"
                + "{\"type\":\"socks\",\"tag\":\"hop\",\"server\":\"example.net\","
                + "\"server_port\":1080,\"username\":\"synthetic-user\","
                + "\"password\":\"synthetic-pass\"}]}";
        List<Profile> detourImported = Profile.parseImport(detour);
        check("detour hop folded not listed", detourImported.size() == 1);
        Profile main = detourImported.isEmpty() ? null : detourImported.get(0);
        check("detour params present", main != null
                && main.detourProfile() != null
                && "socks".equals(main.detourProfile().protocol));
        String detourCfg = main == null ? ""
                : XrayConfig.build(main, new XrayConfig.Options());
        check("detour chain in xray config",
                detourCfg.contains("\"dialerProxy\":\"chain\"")
                        && detourCfg.contains("\"tag\":\"chain\"")
                        && MiniJson.parseObject(detourCfg) != null);

        // --- Xray dialerProxy chain ---
        String dialer = "{\"outbounds\":["
                + "{\"protocol\":\"trojan\",\"tag\":\"main\",\"settings\":{"
                + "\"address\":\"example.com\",\"port\":443,"
                + "\"password\":\"synthetic-pass\"},\"streamSettings\":{"
                + "\"network\":\"tcp\",\"security\":\"tls\","
                + "\"sockopt\":{\"dialerProxy\":\"hop\"}}},"
                + "{\"protocol\":\"socks\",\"tag\":\"hop\",\"settings\":{"
                + "\"address\":\"example.net\",\"port\":1080}}]}";
        List<Profile> dialerImported = Profile.parseImport(dialer);
        check("dialerProxy folded", dialerImported.size() == 1
                && dialerImported.get(0).detourProfile() != null);

        // --- bare outbound object and array root ---
        check("bare outbound object", Profile.parseImport(
                "{\"type\":\"anytls\",\"tag\":\"a\",\"server\":\"example.com\","
                        + "\"server_port\":443,\"password\":\"synthetic-pass\","
                        + "\"tls\":{\"enabled\":true,\"server_name\":\"example.com\"}}")
                .size() == 1);
        check("array root", Profile.parseImport(
                "[{\"type\":\"anytls\",\"tag\":\"a\",\"server\":\"example.com\","
                        + "\"server_port\":443,\"password\":\"synthetic-pass\"}]")
                .size() == 1);

        // --- sing-box naive quic + tuic udp_over_stream round-trip ---
        String naive = "{\"outbounds\":[{\"type\":\"naive\",\"tag\":\"n\","
                + "\"server\":\"example.com\",\"server_port\":443,"
                + "\"username\":\"synthetic-user\",\"password\":\"synthetic-pass\","
                + "\"quic\":true,\"quic_congestion_control\":\"bbr\","
                + "\"tls\":{\"enabled\":true,\"server_name\":\"example.com\"}}]}";
        Profile naiveP = find(Profile.parseImport(naive), "naive");
        check("naive quic import", naiveP != null
                && "1".equals(naiveP.param("quic")));
        check("naive quic in sing-box config", naiveP != null
                && SingBoxEngine.buildConfig(naiveP).contains("\"quic\":true"));

        // --- transport headers / http host list ---
        String ws = "{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"w\","
                + "\"server\":\"example.com\",\"server_port\":443,"
                + "\"uuid\":\"11111111-2222-3333-4444-555555555555\","
                + "\"transport\":{\"type\":\"ws\",\"path\":\"/ws\","
                + "\"headers\":{\"Host\":\"cdn.example.com\"}},"
                + "\"tls\":{\"enabled\":true,\"server_name\":\"example.com\"}}]}";
        Profile wsP = find(Profile.parseImport(ws), "vless");
        check("ws host header import", wsP != null
                && "cdn.example.com".equals(wsP.param("host"))
                && "/ws".equals(wsP.param("path")));

        // Serverless/MITM full config -> custom profile, TUN added
        String serverless = "[{\"remarks\":\"Serverless frag\","
                + "\"inbounds\":[{\"tag\":\"socks-in\",\"protocol\":\"socks\",\"port\":10808}],"
                + "\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\","
                + "\"streamSettings\":{\"sockopt\":{\"dialMode\":\"Decoy222.auto.chatgpt.com\"}}}],"
                + "\"routing\":{\"rules\":[]}}]";
        java.util.List<Profile> custom = Profile.parseImport(serverless);
        check("serverless custom imported", custom.size() == 1
                && "custom".equals(custom.get(0).protocol)
                && custom.get(0).isConnectable());
        if (!custom.isEmpty()) {
            String cfg = XrayConfig.build(custom.get(0),
                    new XrayConfig.Options());
            check("custom tun inbound added", cfg.contains("\"tun-in\""));
            check("custom outbound kept", cfg.contains("Decoy222.auto.chatgpt.com"));
            ManualProfile.Fields cf = ManualProfile.fromProfile(custom.get(0));
            cf.name = "Edited serverless";
            Profile ce = ManualProfile.toEditedProfile(cf);
            check("custom edit round-trip", ce != null
                    && "Edited serverless".equals(ce.name));
        }

        System.out.println("JsonImportTest: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
