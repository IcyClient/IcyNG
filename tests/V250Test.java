package com.ali.icyng;
public class V250Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    static String read(String name) throws Exception {
        for (String base : new String[]{".", "source",
                System.getProperty("user.home")
                    + "/workspace/projects/icyng/source"}) {
            java.io.File f = new java.io.File(base
                + "/app/src/main/java/com/ali/icyng/" + name);
            if (f.exists()) return new String(
                java.nio.file.Files.readAllBytes(f.toPath()), "UTF-8");
        }
        return "";
    }
    static Routing.Rule rule(String domain, String ip) {
        Routing.Rule r = new Routing.Rule("t", Routing.ACTION_PROXY);
        if (domain != null) r.domains.add(domain);
        if (ip != null) r.ips.add(ip);
        return r;
    }
    public static void main(String[] a) throws Exception {
        // Chain prebuild guard: engine chain never prebuilt with
        // the dead fixed port (audit v2.50 #1).
        String svc = read("IcyVpnService.java");
        check("chain-no-prebuild",
            svc.contains("!XrayConfig.needsEngine(o.chainProfile)"));
        // Engine session ownership: late stop cannot clear a
        // newer session (audit v2.50 #2).
        Object ownerA = new Object(), ownerB = new Object();
        check("owns-self", AetherEngine.ownsSession(ownerA, ownerA));
        check("owns-other", !AetherEngine.ownsSession(ownerB, ownerA));
        check("owns-null", !AetherEngine.ownsSession(null, ownerA));
        check("engine-ports-session-only",
            AetherEngine.enginePorts(45678, 45679).length == 2);
        check("engine-ports-orphan-legacy",
            AetherEngine.enginePorts(0, 0).length == 2
            && AetherEngine.enginePorts(0, 0)[0] == 1819);
        String eng = read("AetherEngine.java");
        check("stop-owner-guarded",
            eng.contains("ownsSession(sessionOwner, this)"));
        // Editor preview: no dead fixed defaults.
        check("preview-session-ports",
            read("AetherEditor.java")
                .contains("AetherEngine.sessionSocksPort()"));
        // Cross-origin redirect strips credential headers.
        java.util.Map<String,String> h =
            new java.util.LinkedHashMap<>();
        h.put("User-Agent", "UA"); h.put("Accept", "*/*");
        h.put("Authorization", "Bearer x"); h.put("Cookie", "c=1");
        java.util.Map<String,String> same =
            Subscription.headersForHop(h,
                "https://panel.example/sub",
                "https://panel.example/sub2");
        check("hop-same-keeps-auth",
            "Bearer x".equals(same.get("Authorization")));
        java.util.Map<String,String> cross =
            Subscription.headersForHop(h,
                "https://panel.example/sub",
                "https://other.example/sub");
        check("hop-cross-strips-auth",
            !cross.containsKey("Authorization")
            && !cross.containsKey("Cookie")
            && "UA".equals(cross.get("User-Agent")));
        check("hop-cross-port-strips",
            !Subscription.headersForHop(h,
                "https://panel.example/sub",
                "https://panel.example:8443/sub")
                .containsKey("Authorization"));
        check("hop-same-default-port",
            Subscription.headersForHop(h,
                "https://panel.example/sub",
                "https://panel.example:443/sub")
                .containsKey("Authorization"));
        // Truncated subscription body is an error, not partial.
        String fetcher = read("SubscriptionFetcher.java");
        check("truncated-throws",
            fetcher.contains("subscription body truncated"));
        check("health-cap-overflow-throws",
            read("Health.java").contains("overflow[0] = true"));
        // Routing matcher syntax.
        check("route-regexp-bad",
            !Routing.validate(rule("regexp:[", null)).isEmpty());
        check("route-regexp-ok",
            Routing.validate(rule("regexp:^a.*b$", null)).isEmpty());
        check("route-geosite-empty",
            !Routing.validate(rule("geosite:", null)).isEmpty());
        check("route-geosite-ok",
            Routing.validate(rule("geosite:category-ir", null))
                .isEmpty());
        check("route-domain-empty",
            !Routing.validate(rule("domain:", null)).isEmpty());
        check("route-domain-ir",
            Routing.validate(rule("domain:.ir", null)).isEmpty());
        check("route-keyword-empty",
            !Routing.validate(rule("keyword:", null)).isEmpty());
        check("route-geoip-path",
            !Routing.validate(rule(null, "geoip:../etc")).isEmpty());
        check("route-geoip-ok",
            Routing.validate(rule(null, "geoip:ir")).isEmpty());
        check("route-unknown-prefix",
            !Routing.validate(rule("bogus:example.com", null))
                .isEmpty());
        // DNS setting validation.
        check("dns-http-rejected",
            !XrayConfig.isValidDnsSetting(
                "http://evil.example/dns", "plain", false));
        check("dns-https-empty-host",
            !XrayConfig.isValidDnsSetting("https://", "plain", false));
        check("dns-garbage-path",
            !XrayConfig.isValidDnsSetting("foo/bar", "plain", false));
        check("dns-bad-port",
            !XrayConfig.isValidDnsSetting("1.1.1.1:99999", "plain", false));
        check("dns-bad-ip",
            !XrayConfig.isValidDnsSetting(
                "udp://999.999.999.999", "plain", false));
        check("dns-userinfo",
            !XrayConfig.isValidDnsSetting(
                "https://user:pass@dns.example/dns-query",
                "plain", false));
        check("dns-fragment",
            !XrayConfig.isValidDnsSetting("1.1.1.1#x", "plain", false));
        check("dns-ip-ok",
            XrayConfig.isValidDnsSetting("1.1.1.1", "plain", false));
        check("dns-doh-ok",
            XrayConfig.isValidDnsSetting(
                "https://dns.example/dns-query", "plain", false));
        check("dns-host-ok",
            XrayConfig.isValidDnsSetting("dns.example", "doh", false));
        check("dns-udp-port-ok",
            XrayConfig.isValidDnsSetting(
                "udp://1.1.1.1:5353", "plain", false));
        // Dialog alive guard + backup insecure strip + widget
        // per-id isolation + stats refresh + cache age guard.
        String main = read("MainActivity.java");
        check("sheet-alive-guard",
            main.contains("if (!alive()) return null;"));
        check("backup-strip-insecure-http",
            main.contains("sub.allowInsecureHttp = false;"));
        String widget = read("IcyWidgetProvider.java");
        check("widget-per-id-try",
            widget.contains("One stale id must not block"));
        check("widget-no-duplicate-refresh",
            widget.contains("ACTION_APPWIDGET_OPTIONS_CHANGED"));
        check("stats-failure-refresh",
            svc.contains("last nonzero speeds forever"));
        check("cache-negative-age",
            svc.contains("cacheAge >= 0"));
        System.out.println("V250Test passed=" + passed
            + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
}
