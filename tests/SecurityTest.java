package com.ali.icyng;

import java.util.List;
import java.util.Random;

/**
 * Security regression tests (synthetic only): parser fuzzing must never
 * crash, HTTPS-only subscriptions, TLS pin never bypassed, unsafe flags,
 * update repo validation. No network, no real configs.
 */
public class SecurityTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }

    public static void main(String[] args) {
        // HTTPS-only subscription URLs
        check("https sub ok", Subscription.validateUrl("https://example.com/sub").isEmpty());
        check("http sub refused", !Subscription.validateUrl("http://example.com/sub").isEmpty());
        check("file sub refused", !Subscription.validateUrl("file:///etc/passwd").isEmpty());
        check("javascript sub refused",
                !Subscription.validateUrl("javascript:alert(1)").isEmpty());
        check("empty sub refused", !Subscription.validateUrl("").isEmpty());
        check("null sub refused", !Subscription.validateUrl(null).isEmpty());

        // Update repo validation (no path traversal / URL injection)
        check("repo ok", Updater.isValidRepo("owner/IcyNG"));
        check("repo traversal refused", !Updater.isValidRepo("../etc"));
        check("repo url refused", !Updater.isValidRepo("https://evil.example/x"));
        check("repo empty refused", !Updater.isValidRepo(""));
        check("repo space refused", !Updater.isValidRepo("own er/repo"));

        // HY2 pin preserved, allowInsecure never emitted
        String pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        Profile hy = Profile.parse("hysteria2://auth@example.net:8446?sni=example.net"
                + "&pinSHA256=" + pin + "&insecure=1#t");
        String cfg = XrayConfig.build(hy, new XrayConfig.Options());
        check("hy2 pin kept", cfg.contains(pin));
        check("hy2 no allowInsecure", !cfg.contains("allowInsecure"));

        // Unsafe classification
        Profile aether = Profile.parse("aether://?protocol=masque&insecure=1#t");
        check("aether insecure flagged",
                aether == null || aether.unsafeReasons().contains("insecure-flag"));
        Profile plain = Profile.parse("vless://11111111-2222-3333-4444-555555555555"
                + "@example.com:443?security=none#t");
        check("vless no-security flagged",
                plain != null && plain.unsafeReasons().contains("no-security"));

        // Deterministic parser fuzz: mutations must never throw
        String[] seeds = {
            "vless://11111111-2222-3333-4444-555555555555@example.com:8443?type=ws&security=tls&sni=example.com#t",
            "hysteria2://auth@example.net:8446?obfs=salamander&sni=example.net#t",
            "trojan://pass@example.com:443?security=tls#t",
            "ss://YWVzLTI1Ni1nY206cGFzcw==@example.com:8388#t",
            "aether://?protocol=masque&region=US#t",
            "wireguard://cHJpdmF0ZQ==@example.com:51820?publicKey=cHVi#t",
        };
        Random rnd = new Random(42);
        int crashes = 0;
        for (int i = 0; i < 4000; i++) {
            String s = seeds[rnd.nextInt(seeds.length)];
            StringBuilder sb = new StringBuilder(s);
            int mutations = 1 + rnd.nextInt(6);
            for (int m = 0; m < mutations && sb.length() > 0; m++) {
                int pos = rnd.nextInt(sb.length());
                switch (rnd.nextInt(3)) {
                    case 0: sb.setCharAt(pos, (char) rnd.nextInt(128)); break;
                    case 1: sb.deleteCharAt(pos); break;
                    default: sb.insert(pos, (char) rnd.nextInt(128)); break;
                }
            }
            try {
                Profile p = Profile.parse(sb.toString());
                if (p != null) {
                    p.unsafeReasons();
                    p.badge();
                    XrayConfig.build(p, new XrayConfig.Options());
                }
                Profile.parseImport(sb.toString());
                Profile.decodeSubscription(sb.toString());
            } catch (IllegalArgumentException controlled) {
                // Designed rejection of malformed input; callers catch it.
            } catch (Throwable t) {
                crashes++;
                if (crashes <= 3) System.out.println("fuzz crash: " + t);
            }
        }
        check("parser fuzz 4000 no crash", crashes == 0);

        // Oversized / hostile inputs bounded
        StringBuilder big = new StringBuilder("vless://");
        for (int i = 0; i < 200000; i++) big.append('a');
        boolean bigOk = true;
        try {
            Profile.parse(big.toString());
            List<Profile> many = Profile.parseImport(big.toString());
            bigOk = many.size() <= Subscription.MAX_PROFILES_PER_SUB + 1000;
        } catch (Throwable t) { bigOk = false; }
        check("oversized input bounded", bigOk);

        // JSON parser fuzz
        int jsonCrashes = 0;
        String[] jsonSeeds = {"{\"a\":[1,2,{\"b\":\"c\"}]}", "[true,null,1.5]", "{\"x\":\"\\u0041\"}"};
        for (int i = 0; i < 2000; i++) {
            StringBuilder sb = new StringBuilder(jsonSeeds[rnd.nextInt(jsonSeeds.length)]);
            for (int m = 0; m < 4 && sb.length() > 0; m++) {
                sb.setCharAt(rnd.nextInt(sb.length()), (char) rnd.nextInt(128));
            }
            try { MiniJson.parse(sb.toString()); }
            catch (IllegalArgumentException controlled) { /* designed */ }
            catch (Throwable t) { jsonCrashes++; }
        }
        check("json fuzz 2000 no crash", jsonCrashes == 0);

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
}
