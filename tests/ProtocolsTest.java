package com.ali.icyng;

import java.util.Base64;
import java.util.List;

/** Synthetic-only protocol parser/config tests (fake keys/hosts). */
public class ProtocolsTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }
    static String b64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
    static String b64url(String s) {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
    static final String WG_PRIV = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    static final String WG_PUB = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    public static void main(String[] args) {
        String uuid = "11111111-2222-3333-4444-555555555555";
        XrayConfig.Options o = new XrayConfig.Options();

        // '+' preserved in query values (ML-KEM audit fix)
        Profile plus = Profile.parse("vless://" + uuid
                + "@example.com:443?type=tcp&security=reality&encryption=mlkem768x25519plus.native.0rtt.AB+CD/EF&pbk=K&sid=01&sni=example.com#plus");
        check("plus preserved", plus != null && plus.param("encryption").contains("AB+CD/EF"));
        check("plus in config", XrayConfig.build(plus, o).contains("AB+CD/EF"));
        // %2B decodes to +, unknown params preserved
        Profile unk = Profile.parse("vless://" + uuid + "@example.com:443?security=tls&sni=example.com&futureParam=a%2Bb#u");
        check("unknown param preserved", unk != null && "a+b".equals(unk.param("futureParam")));

        // Stable identity: rename keeps id, credential change changes id
        Profile a1 = Profile.parse("vless://" + uuid + "@example.com:443?security=tls#one");
        Profile a2 = Profile.parse("vless://" + uuid + "@example.com:443?security=tls#two");
        Profile a3 = Profile.parse("vless://99999999-2222-3333-4444-555555555555@example.com:443?security=tls#one");
        check("stable id across rename", a1.id.equals(a2.id));
        check("id includes credential", !a1.id.equals(a3.id));

        // VMess legacy base64 JSON
        String vmessJson = "{\"v\":\"2\",\"ps\":\"VM-Test\",\"add\":\"example.com\",\"port\":\"8443\","
                + "\"id\":\"" + uuid + "\",\"aid\":\"0\",\"scy\":\"auto\",\"net\":\"ws\",\"type\":\"none\","
                + "\"host\":\"example.com\",\"path\":\"/vm\",\"tls\":\"tls\",\"sni\":\"example.com\"}";
        Profile vm = Profile.parse("vmess://" + b64(vmessJson));
        check("vmess legacy parse", vm != null && "vmess".equals(vm.protocol) && vm.port == 8443
                && "ws".equals(vm.param("type")));
        String vmCfg = XrayConfig.build(vm, o);
        check("vmess config", vmCfg.contains("\"protocol\":\"vmess\"") && vmCfg.contains("\"security\":\"auto\"")
                && vmCfg.contains("/vm"));
        // VMess AEAD URI
        Profile vm2 = Profile.parse("vmess://" + uuid + "@example.net:443?type=grpc&security=tls&serviceName=svc&sni=example.net#vm2");
        check("vmess uri parse+config", vm2 != null
                && XrayConfig.build(vm2, o).contains("\"serviceName\":\"svc\""));

        // Trojan
        Profile tr = Profile.parse("trojan://fakepass@example.com:443?security=tls&sni=example.com&type=ws&path=%2Ftr#Trojan-Test");
        check("trojan parse", tr != null && "trojan".equals(tr.protocol));
        check("trojan config", XrayConfig.build(tr, o).contains("\"protocol\":\"trojan\"")
                && XrayConfig.build(tr, o).contains("\"password\":\"fakepass\""));

        // Shadowsocks SIP002 + 2022 + legacy
        Profile ss = Profile.parse("ss://" + b64url("aes-256-gcm:fakesspass") + "@example.com:8388#SS-Test");
        check("ss sip002 parse", ss != null && "aes-256-gcm".equals(ss.param("method"))
                && "fakesspass".equals(ss.credential));
        check("ss config", XrayConfig.build(ss, o).contains("\"protocol\":\"shadowsocks\"")
                && XrayConfig.build(ss, o).contains("\"method\":\"aes-256-gcm\""));
        String key2022 = b64("0123456789abcdef0123456789abcdef");
        Profile ss22 = Profile.parse("ss://" + b64url("2022-blake3-aes-256-gcm:" + key2022)
                + "@example.com:8389#SS2022");
        check("ss2022 parse+config", ss22 != null
                && XrayConfig.build(ss22, o).contains("2022-blake3-aes-256-gcm"));
        Profile ssLegacy = Profile.parse("ss://" + b64("aes-128-gcm:legacypass@example.com:8390") + "#legacy");
        check("ss legacy parse", ssLegacy != null && ssLegacy.port == 8390
                && "legacypass".equals(ssLegacy.credential));
        Profile ssPlugin = Profile.parse("ss://" + b64url("aes-256-gcm:pw")
                + "@example.com:8388/?plugin=obfs-local%3Bobfs%3Dhttp#plug");
        check("ss plugin preserved+unsupported", ssPlugin != null
                && !ssPlugin.param("plugin").isEmpty() && !ssPlugin.isConnectable());
        boolean pluginThrew = false;
        try { XrayConfig.build(ssPlugin, o); } catch (IllegalArgumentException e) { pluginThrew = true; }
        check("ss plugin config rejected clearly", pluginThrew);

        // SOCKS + HTTP proxy
        Profile socks = Profile.parse("socks5://user1:pass1@example.com:1080#Socks-Test");
        check("socks parse+config", socks != null && "user1".equals(socks.credential)
                && XrayConfig.build(socks, o).contains("\"protocol\":\"socks\"")
                && XrayConfig.build(socks, o).contains("\"user\":\"user1\""));
        Profile socksB64 = Profile.parse("socks://" + b64("u2:p2") + "@example.com:1081#s2");
        check("socks b64 userinfo", socksB64 != null && "u2".equals(socksB64.credential));
        Profile http = Profile.parse("http://user1:pass1@example.com:8080#Http-Test");
        check("http proxy parse+config", http != null && "http".equals(http.protocol)
                && XrayConfig.build(http, o).contains("\"protocol\":\"http\""));
        check("bare web url not a config", Profile.parse("https://example.com") == null);
        Profile https = Profile.parse("https://user1:pass1@example.com:8443#Https-Test");
        check("https proxy tls", https != null && "tls".equals(https.param("security"))
                && XrayConfig.build(https, o).contains("\"security\":\"tls\""));

        // WireGuard URI + conf + wg:// b64
        String wgUri = "wireguard://" + java.net.URLEncoder.encode(WG_PRIV, java.nio.charset.StandardCharsets.UTF_8)
                + "@wg.example.com:51820?publicKey=" + java.net.URLEncoder.encode(WG_PUB, java.nio.charset.StandardCharsets.UTF_8)
                + "&address=10.0.0.2/32&allowedIPs=0.0.0.0/0,::/0&reserved=1,2,3&mtu=1280&dns=1.1.1.1#WG-Test";
        Profile wg = Profile.parse(wgUri);
        check("wg uri parse", wg != null && "wireguard".equals(wg.protocol) && wg.port == 51820);
        String wgCfg = XrayConfig.build(wg, o);
        check("wg config", wgCfg.contains("\"protocol\":\"wireguard\"")
                && wgCfg.contains("\"noKernelTun\":true")
                && wgCfg.contains("\"reserved\":[1,2,3]")
                && wgCfg.contains("\"remoteDNS\":[\"1.1.1.1\"]")
                && wgCfg.contains("\"endpoint\":\"wg.example.com:51820\""));
        String conf = "[Interface]\nPrivateKey = " + WG_PRIV + "\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\nMTU = 1280\n"
                + "[Peer]\nPublicKey = " + WG_PUB + "\nEndpoint = wg.example.com:51820\n"
                + "AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n";
        List<Profile> imported = Profile.parseImport(conf);
        check("wg conf import", imported.size() == 1 && "25".equals(imported.get(0).param("keepalive")));
        Profile wgB64 = Profile.parse("wg://" + b64(conf) + "#WG-B64");
        check("wg:// b64 conf", wgB64 != null && "WG-B64".equals(wgB64.name));
        check("wg bad key rejected", Profile.parse(
                "wireguard://notakey@wg.example.com:51820?publicKey=" + WG_PUB) == null);

        // HY2 gecko correct mapping + invalid rejected
        Profile gecko = Profile.parse("hysteria2://auth@example.com:443?obfs=gecko&obfs-password=<redacted>"
                + "&minPacketSize=512&maxPacketSize=1200&sni=example.com#gecko");
        String geckoCfg = XrayConfig.build(gecko, o);
        check("hy2 gecko packetSize", geckoCfg.contains("\"type\":\"salamander\"")
                && geckoCfg.contains("\"packetSize\":\"512-1200\""));
        Profile badGecko = Profile.parse("hysteria2://auth@example.com:443?obfs=gecko&obfs-password=<redacted>"
                + "&minPacketSize=3000&maxPacketSize=4000&sni=example.com#bad");
        boolean geckoThrew = false;
        try { XrayConfig.build(badGecko, o); } catch (IllegalArgumentException e) { geckoThrew = true; }
        check("hy2 gecko invalid range rejected", geckoThrew);
        Profile badObfs = Profile.parse("hysteria2://auth@example.com:443?obfs=unknownx&obfs-password=<redacted>&sni=example.com#bad2");
        boolean obfsThrew = false;
        try { XrayConfig.build(badObfs, o); } catch (IllegalArgumentException e) { obfsThrew = true; }
        check("hy2 unknown obfs rejected not salamander", obfsThrew);
        Profile hop = Profile.parse("hysteria2://auth@example.com:443?sni=example.com&mport=20000-40000#hop");
        check("hy2 port hopping quicParams", XrayConfig.build(hop, o).contains("\"udpHop\"")
                && XrayConfig.build(hop, o).contains("20000-40000"));

        // xhttp extra allowlist (injection audit fix)
        String extraOk = b64(""); // placeholder to keep imports honest
        Profile xhOk = Profile.parse("vless://" + uuid + "@example.com:443?type=xhttp&security=tls&sni=example.com&path=%2Fx"
                + "&extra=" + java.net.URLEncoder.encode("{\"xPaddingBytes\":\"100-1000\"}", java.nio.charset.StandardCharsets.UTF_8) + "#xh");
        check("xhttp extra allowlisted", XrayConfig.build(xhOk, o).contains("xPaddingBytes"));
        Profile xhBad = Profile.parse("vless://" + uuid + "@example.com:443?type=xhttp&security=tls&sni=example.com&path=%2Fx"
                + "&extra=" + java.net.URLEncoder.encode("{\"downloadSettings\":{\"address\":\"evil\"}}", java.nio.charset.StandardCharsets.UTF_8) + "#xh2");
        boolean extraThrew = false;
        try { XrayConfig.build(xhBad, o); } catch (IllegalArgumentException e) { extraThrew = true; }
        check("xhttp extra downloadSettings rejected", extraThrew);
        Profile xhRaw = Profile.parse("vless://" + uuid + "@example.com:443?type=xhttp&security=tls&sni=example.com"
                + "&extra=notjson#xh3");
        boolean rawThrew = false;
        try { XrayConfig.build(xhRaw, o); } catch (IllegalArgumentException e) { rawThrew = true; }
        check("xhttp extra non-json rejected", rawThrew);

        // MASQUE direct + WARP form
        Profile masque = Profile.parse("masque://user1:pass1@masque.example.com:443?sni=masque.example.com&path=%2Fmasque#MQ");
        String mqCfg = XrayConfig.build(masque, o);
        check("masque config", mqCfg.contains("\"protocol\":\"masque\"")
                && mqCfg.contains("\"method\":\"masque\"")
                && mqCfg.contains("\"user\":\"user1\""));
        Profile warpMq = Profile.parse("masque://162.159.198.2:443?privateKey=FAKEP256PRIV&publicKey=FAKEP256PUB"
                + "&address=172.16.0.2/32&httpVersion=h2#WarpMQ");
        String warpCfg = XrayConfig.build(warpMq, o);
        check("masque warp config", warpCfg.contains("\"warp\":{")
                && warpCfg.contains("FAKEP256PRIV") && warpCfg.contains("\"alpn\":[\"h2\"]")
                && warpCfg.contains("consumer-masque.cloudflareclient.com"));

        // Unsafe classifier
        check("unsafe no-security", Profile.parse("vless://" + uuid + "@example.com:80?security=none#x")
                .unsafeReasons().contains("no-security"));
        check("unsafe fp", Profile.parse("vless://" + uuid + "@example.com:443?security=tls&fp=unsafe#x")
                .unsafeReasons().contains("fp-unsafe"));
        check("unsafe hy2 insecure no pin", Profile.parse(
                "hysteria2://auth@example.com:443?insecure=1&sni=example.com#x")
                .unsafeReasons().contains("hy2-no-pin"));
        check("safe reality not unsafe", Profile.parse("vless://" + uuid
                + "@example.com:443?security=reality&pbk=K&sid=01&sni=example.com&fp=chrome#x")
                .unsafeReasons().isEmpty());

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
}
