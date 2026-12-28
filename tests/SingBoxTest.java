package com.ali.icyng;

import java.util.List;
import java.util.Map;

/** sing-box chunk tests (rows 21/36): link parsers, config builder,
 *  sing-box/Xray JSON import round-trip. All fixtures synthetic. */
public class SingBoxTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> firstOutbound(String configJson) {
        Map<String, Object> cfg = MiniJson.parseObject(configJson);
        List<Object> obs = (List<Object>) cfg.get("outbounds");
        return (Map<String, Object>) obs.get(0);
    }

    public static void main(String[] args) {
        // --- link parsers (row 21)
        Profile tuic = Profile.parse(
                "tuic://11111111-2222-3333-4444-555555555555:synthetic-pass@example.com:443"
                + "?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=example.com#TUIC-one");
        check("tuic link parses", tuic != null && "tuic".equals(tuic.protocol)
                && tuic.port == 443 && "TUIC".equals(tuic.badge()) && tuic.isConnectable());
        String tuicCfg = SingBoxEngine.buildConfig(tuic);
        Map<String, Object> tuicOut = firstOutbound(tuicCfg);
        check("tuic config outbound", "tuic".equals(tuicOut.get("type"))
                && "11111111-2222-3333-4444-555555555555".equals(tuicOut.get("uuid"))
                && "synthetic-pass".equals(tuicOut.get("password"))
                && "bbr".equals(tuicOut.get("congestion_control")));
        check("tuic config socks inbound loopback",
                tuicCfg.contains("\"listen\":\"127.0.0.1\"")
                && tuicCfg.contains("\"listen_port\":" + SingBoxEngine.SOCKS_PORT));

        Profile naive = Profile.parse(
                "naive+https://user:synthetic-pass@example.com:443?sni=example.com#Naive-one");
        check("naive link parses", naive != null && "naive".equals(naive.protocol)
                && naive.isConnectable());
        Map<String, Object> naiveOut = firstOutbound(SingBoxEngine.buildConfig(naive));
        check("naive config outbound", "naive".equals(naiveOut.get("type"))
                && "user".equals(naiveOut.get("username"))
                && "synthetic-pass".equals(naiveOut.get("password")));

        Profile anytls = Profile.parse(
                "anytls://synthetic-pass@example.com:8443?sni=example.com#Any-one");
        check("anytls link parses", anytls != null && "anytls".equals(anytls.protocol)
                && anytls.port == 8443 && anytls.isConnectable());
        Map<String, Object> anyOut = firstOutbound(SingBoxEngine.buildConfig(anytls));
        check("anytls config outbound", "anytls".equals(anyOut.get("type"))
                && "synthetic-pass".equals(anyOut.get("password")));

        // Insecure is never emitted unless explicitly requested, and is flagged.
        check("tuic no insecure by default", !tuicCfg.contains("\"insecure\":true"));
        Profile insecure = Profile.parse(
                "anytls://synthetic-pass@example.com:443?insecure=1#bad");
        check("insecure flagged unsafe", insecure != null && insecure.isUnsafe()
                && !SingBoxEngine.buildConfig(insecure).contains("\"insecure\":true"));

        // Fork-only protocols are not parsed as connectable profiles.
        check("mieru link not offered", Profile.parse("mieru://u:p@example.com:443") == null);
        check("juicity link not offered", Profile.parse("juicity://u:p@example.com:443") == null);

        // --- sing-box JSON import (row 36) incl. ShadowTLS detour
        String sbJson = "{\"outbounds\":["
                + "{\"type\":\"tuic\",\"tag\":\"t1\",\"server\":\"example.com\",\"server_port\":443,"
                + "\"uuid\":\"11111111-2222-3333-4444-555555555555\",\"password\":\"synthetic-pass\","
                + "\"congestion_control\":\"cubic\",\"tls\":{\"enabled\":true,"
                + "\"server_name\":\"example.com\",\"alpn\":[\"h3\"]}},"
                + "{\"type\":\"shadowtls\",\"tag\":\"st\",\"server\":\"example.com\",\"server_port\":443,"
                + "\"version\":3,\"password\":\"synthetic-pass\","
                + "\"tls\":{\"enabled\":true,\"server_name\":\"example.com\"},\"detour\":\"ss-out\"},"
                + "{\"type\":\"shadowsocks\",\"tag\":\"ss-out\",\"server\":\"example.net\","
                + "\"server_port\":8388,\"method\":\"2022-blake3-aes-128-gcm\","
                + "\"password\":\"AAAAAAAAAAAAAAAAAAAAAA==\"},"
                + "{\"type\":\"direct\",\"tag\":\"direct\"},"
                + "{\"type\":\"selector\",\"tag\":\"sel\",\"outbounds\":[\"t1\"]},"
                + "{\"type\":\"mieru\",\"tag\":\"m\",\"server\":\"example.com\",\"server_port\":443}"
                + "]}";
        List<Profile> imported = Profile.parseImport(sbJson);
        check("sing-box json import count (detour folded)", imported.size() == 2);
        Profile st = null, t1 = null;
        for (Profile p : imported) {
            if ("shadowtls".equals(p.protocol)) st = p;
            if ("tuic".equals(p.protocol)) t1 = p;
        }
        check("shadowtls import with detour", st != null && st.isConnectable()
                && "2022-blake3-aes-128-gcm".equals(st.param("ss_method"))
                && "example.net".equals(st.param("ss_server")));
        String stCfg = st == null ? "" : SingBoxEngine.buildConfig(st);
        check("shadowtls config detour", stCfg.contains("\"detour\":\"proxy-ss\"")
                && stCfg.contains("\"type\":\"shadowsocks\"")
                && stCfg.contains("\"version\":3"));
        check("tuic import congestion preserved", t1 != null
                && "cubic".equals(t1.param("congestion_control")));

        // ShadowTLS without detour password is honestly not connectable.
        Profile bareSt = new Profile();
        bareSt.protocol = "shadowtls"; bareSt.address = "example.com"; bareSt.port = 443;
        check("shadowtls without detour unsupported", !bareSt.isConnectable());

        // --- Xray JSON import (row 36), dangerous outbounds skipped
        String xrayJson = "{\"outbounds\":["
                + "{\"protocol\":\"vless\",\"tag\":\"v1\",\"settings\":{\"vnext\":[{"
                + "\"address\":\"example.com\",\"port\":443,\"users\":[{"
                + "\"id\":\"11111111-2222-3333-4444-555555555555\",\"flow\":\"xtls-rprx-vision\","
                + "\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\","
                + "\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"example.com\","
                + "\"publicKey\":\"syntheticPublicKey\",\"shortId\":\"abcd\"}}},"
                + "{\"protocol\":\"freedom\",\"tag\":\"direct\"},"
                + "{\"protocol\":\"blackhole\",\"tag\":\"block\"},"
                + "{\"protocol\":\"trojan\",\"tag\":\"tr\",\"settings\":{\"servers\":[{"
                + "\"address\":\"example.net\",\"port\":8443,\"password\":\"synthetic-pass\"}]},"
                + "\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\","
                + "\"tlsSettings\":{\"serverName\":\"example.net\"},"
                + "\"wsSettings\":{\"path\":\"/ws\",\"headers\":{\"Host\":\"example.net\"}}}}"
                + "]}";
        List<Profile> xImported = Profile.parseImport(xrayJson);
        check("xray json import count", xImported.size() == 2);
        Profile v1 = xImported.isEmpty() ? null : xImported.get(0);
        check("xray vless reality import", v1 != null && "vless".equals(v1.protocol)
                && "reality".equals(v1.param("security"))
                && "syntheticPublicKey".equals(v1.param("pbk"))
                && "xtls-rprx-vision".equals(v1.param("flow")));
        Profile tr = xImported.size() > 1 ? xImported.get(1) : null;
        check("xray trojan ws import", tr != null && "trojan".equals(tr.protocol)
                && "ws".equals(tr.param("type")) && "/ws".equals(tr.param("path")));

        // Garbage JSON imports nothing, never guesses.
        check("garbage json empty", Profile.parseImport("{not json").isEmpty());
        check("empty outbounds empty",
                Profile.parseImport("{\"outbounds\":[]}").isEmpty());

        Profile xrayStation = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443#xray");

        // Policy-group single-exit modes: first/sticky never rotate the exit.
        Profile user = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443"
                + "?security=tls&sni=example.com#user");
        for (String strategy : new String[]{"first", "sticky"}) {
            XrayConfig.Options o = new XrayConfig.Options();
            o.balancerStrategy = strategy;
            o.pool = java.util.Arrays.asList(user, xrayStation);
            String cfg = XrayConfig.build(user, o);
            check("balancer " + strategy + " single exit",
                    !cfg.contains("\"balancers\"")
                    && MiniJson.parseObject(cfg) != null);
        }

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
}
