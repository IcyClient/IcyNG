package com.ali.icyng;

import java.util.List;
import java.util.Map;

/** v2.21 regression tests: MiniJson dup/size caps, canonical B64,
 *  insecure alias case, sing-box ECH list, AntiDpi validation wiring,
 *  Aether imported-enum validation, log redaction gaps. Synthetic. */
public class V221Test {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }

    public static void main(String[] args) {
        // MiniJson duplicate keys rejected
        boolean dupThrown = false;
        try { MiniJson.parseObject("{\"insecure\":false,\"insecure\":true}"); }
        catch (IllegalArgumentException e) {
            dupThrown = e.getMessage().contains("duplicate key");
        }
        check("minijson-duplicate-key-rejected", dupThrown);
        check("minijson-normal-ok",
                MiniJson.parseObject("{\"a\":1,\"b\":2}").size() == 2);
        // MiniJson bool truthy strings
        Map<String, Object> bm = MiniJson.parseObject(
                "{\"a\":\"1\",\"b\":\"yes\",\"c\":\"0\",\"d\":\"off\"}");
        check("minijson-bool-strings", MiniJson.bool(bm, "a", false)
                && MiniJson.bool(bm, "b", false)
                && !MiniJson.bool(bm, "c", true)
                && !MiniJson.bool(bm, "d", true));

        // Canonical base64
        String key = B64.encode(new byte[32]);
        check("b64-canonical-ok", B64.decodeCanonical(key) != null
                && B64.decodeCanonical(key).length == 32);
        check("b64-canonical-mixed-alphabet-rejected",
                B64.decodeCanonical(key.substring(0, 10) + "-"
                        + key.substring(11)) == null);
        check("b64-canonical-short-rejected",
                B64.decodeCanonical("A") == null);
        check("b64-canonical-bad-pad-rejected",
                B64.decodeCanonical("AB=C") == null);
        check("wg-key-canonical", Profile.validWgKey(key)
                && !Profile.validWgKey(key.substring(0, 43) + "-"));

        // Insecure alias case-insensitive
        Profile p = new Profile();
        p.protocol = "vless";
        p.params.put("AllowInsecure", "1");
        check("insecure-alias-case-insensitive", p.insecureFlag());
        Profile p2 = new Profile();
        p2.protocol = "vless";
        p2.params.put("SKIPCERTVERIFY", "true");
        check("insecure-alias-upper", p2.insecureFlag());

        // sing-box ECH config is a list
        Profile naive = new Profile();
        naive.protocol = "naive";
        naive.address = "a.example.com";
        naive.port = 443;
        naive.params.put("ech", "QUJD");
        Map<String, Object> out = SingBoxEngine.outbound(naive, "proxy");
        Object tls = out.get("tls");
        boolean echList = false;
        if (tls instanceof Map) {
            Object ech = ((Map<?, ?>) tls).get("ech");
            if (ech instanceof Map) {
                Object cfg = ((Map<?, ?>) ech).get("config");
                echList = cfg instanceof List
                        && ((List<?>) cfg).size() == 1
                        && "QUJD".equals(((List<?>) cfg).get(0));
            }
        }
        check("singbox-ech-config-list", echList);

        // AntiDpi validation: unknown fingerprint / strict / alpn
        AntiDpi bad = new AntiDpi();
        bad.fingerprint = "netscape";
        check("antidpi-bad-fingerprint",
                bad.validate().contains("unknown-fingerprint"));
        AntiDpi bad2 = new AntiDpi();
        bad2.decoyStrictRaw = "maybe";
        check("antidpi-bad-strict",
                bad2.validate().contains("unknown-decoy-strict"));
        AntiDpi good = new AntiDpi();
        good.fingerprint = "chrome";
        good.alpn = "h2,http/1.1";
        check("antidpi-good-clean", good.validate().isEmpty());
        // Wired into connect path: streamSettings throws
        Profile vl = Profile.parse("vless://11111111-2222-3333-4444-"
                + "555555555555@a.example.com:443?security=tls"
                + "&sni=a.example.com&fp=netscape#n");
        boolean threw = false;
        try {
            XrayConfig.outbound(vl, "proxy", "", new XrayConfig.Options());
        } catch (IllegalArgumentException e) {
            threw = e.getMessage().contains("anti-dpi");
        }
        check("antidpi-wired-into-connect", threw);
        // Global ech=off clears profile ech in merge
        AntiDpi global = new AntiDpi();
        global.echConfig = "off";
        AntiDpi prof = new AntiDpi();
        prof.echConfig = "QUJD";
        check("antidpi-ech-off-clears",
                global.mergedOver(prof).echConfig.isEmpty());

        // Aether imported unknown enum -> unsupported, not ready
        Profile ae = Profile.parse(
                "aether://?protocol=masque&scan=turbo2#t");
        check("aether-unknown-scan", ae != null
                && "unsupported:aether-scan".equals(ae.connectability()));
        Profile ae2 = Profile.parse(
                "aether://?protocol=masque&scan=turbo&ip=both#t");
        check("aether-known-enums-ready", ae2 != null && ae2.isConnectable());
        Profile ae3 = Profile.parse(
                "aether://?protocol=masque&opener=warp#t");
        check("aether-unknown-opener", ae3 != null
                && "unsupported:aether-opener".equals(ae3.connectability()));

        // Log redaction gaps
        String r = Health.redact(
                "{\"token\":12345,\"private_key\":\"abc\","
                + "\"apiKey\":\"xyz\"} sid=abcd1234");
        check("redact-json-numeric-token", !r.contains("12345"));
        check("redact-private-key-snake", !r.contains("abc"));
        check("redact-apikey", !r.contains("xyz"));
        check("redact-sid", !r.contains("abcd1234"));

        // Custom config insecure aliases stripped (all spellings)
        Profile custom = new Profile();
        custom.protocol = "custom";
        custom.params.put("rawConfig",
                "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{},"
                + "\"streamSettings\":{\"tlsSettings\":{"
                + "\"allow_insecure\":true,\"tlsInsecure\":true,"
                + "\"user_allow_insecure\":true}}}]}");
        String built = XrayConfig.build(custom, new XrayConfig.Options(), true);
        check("custom-insecure-aliases-stripped",
                !built.contains("allow_insecure")
                && !built.contains("tlsInsecure")
                && !built.contains("user_allow_insecure"));

        // Truncated subscription refresh keeps missing owned profiles
        Subscription sub = new Subscription();
        sub.id = "s1"; sub.url = "https://example.com/sub";
        Profile old1 = Profile.parse("vless://11111111-2222-3333-4444-"
                + "555555555555@a.example.com:443?security=tls#old");
        old1.subscriptionId = "s1"; old1.manual = false;
        Profile fresh1 = Profile.parse("vless://22222222-3333-4444-5555-"
                + "666666666666@b.example.com:443?security=tls#new");
        java.util.List<Profile> cur = new java.util.ArrayList<>();
        cur.add(old1);
        java.util.List<Profile> fresh = new java.util.ArrayList<>();
        fresh.add(fresh1);
        Subscription.MergeResult mr = Subscription.merge(
                cur, sub, fresh, "", true);
        check("truncated-merge-keeps-missing", mr.profiles.size() == 2
                && mr.removed == 0);
        Subscription.MergeResult mr2 = Subscription.merge(
                cur, sub, fresh, "", false);
        check("normal-merge-removes-missing", mr2.removed == 1);

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
}
