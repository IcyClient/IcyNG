package com.ali.icyng;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** P0 tests: startup/recovery data clamps, insecure scope, store
 *  migration/cache copies, DNS scoping, per-app modes. Synthetic only. */
public class V220P0Test {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }
    static Profile vless(String extra) {
        return Profile.parse("vless://11111111-2222-3333-4444-555555555555"
                + "@a.example.com:443?security=tls&sni=a.example.com"
                + extra + "#n");
    }

    public static void main(String[] args) {
        // ---- insecure: import/legacy never turns user consent on
        Profile imp = vless("&insecure=1&user_allow_insecure=1");
        check("import-user-allow-stripped", imp != null
                && imp.param("user_allow_insecure").isEmpty()
                && !imp.userAllowInsecure());
        check("import-insecure-not-connectable", imp != null
                && !imp.isConnectable() && imp.insecureFlag());
        Profile aetherImp = Profile.parse(
                "aether://?protocol=masque&allowInsecure=1&userAllowInsecure=1#t");
        check("aether-import-consent-stripped", aetherImp != null
                && !aetherImp.userAllowInsecure()
                && aetherImp.insecureFlag()
                && !aetherImp.isConnectable());
        check("aether-tolink-no-consent", aetherImp != null
                && !aetherImp.toLink().contains("userAllowInsecure")
                && !aetherImp.toLink().contains("user_allow_insecure"));
        // Alias hidden behind a false first alias still counts.
        Profile alias = vless("&insecure=0&allowInsecure=1");
        check("insecure-alias-any-truthy", alias != null && alias.insecureFlag()
                && !alias.isConnectable());
        Profile alias2 = vless("&skip-cert-verify=true");
        check("insecure-skip-cert-alias", alias2 != null && alias2.insecureFlag());
        Profile naive = Profile.parse(
                "naive+https://u:p@a.example.com:443?insecure_concurrency=1#n");
        check("insecure-concurrency-not-tls", naive == null || !naive.insecureFlag());
        // JSON import aliases (sing-box + xray shapes)
        List<Profile> json = Profile.parseImport(
                "{\"outbounds\":[{\"type\":\"trojan\",\"tag\":\"t\","
                + "\"server\":\"a.example.com\",\"server_port\":443,"
                + "\"password\":\"synthetic\",\"tls\":{\"enabled\":true,"
                + "\"server_name\":\"a.example.com\","
                + "\"skip_cert_verify\":true}}]}");
        check("json-skip-cert-import-flagged", json.size() == 1
                && json.get(0).insecureFlag()
                && !json.get(0).isConnectable());
        // User consent on a copy: connectable, original untouched,
        // never persisted/shared.
        Profile consent = imp.copy();
        consent.params.put("user_allow_insecure", "1");
        check("user-consent-copy-connectable", consent.isConnectable()
                && !imp.isConnectable());
        StoreData.Data consentData = new StoreData.Data();
        consentData.profiles.add(consent);
        check("user-consent-not-persisted",
                !StoreData.encode(consentData).contains("user_allow_insecure"));
        // Pin defeats allowInsecure emission; without pin it emits.
        String pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        Profile pinned = vless("&pinSHA256=" + pin);
        pinned.params.put("user_allow_insecure", "1");
        String pinnedCfg = XrayConfig.build(pinned, new XrayConfig.Options());
        check("pin-blocks-allowinsecure-emit",
                !pinnedCfg.contains("\"allowInsecure\":true"));
        Profile unpinned = vless("");
        String plainCfg = XrayConfig.build(unpinned, new XrayConfig.Options());
        check("allowinsecure-off-by-default",
                !plainCfg.contains("\"allowInsecure\":true"));
        unpinned.params.put("user_allow_insecure", "1");
        check("allowinsecure-only-with-consent",
                XrayConfig.build(unpinned, new XrayConfig.Options())
                        .contains("\"allowInsecure\":true"));
        // Custom full config: imported insecure stripped, consent keeps.
        Profile custom = new Profile();
        custom.protocol = "custom"; custom.name = "c";
        custom.params.put("rawConfig",
                "{\"inbounds\":[],\"outbounds\":[{\"tag\":\"proxy\","
                + "\"protocol\":\"vless\",\"settings\":{\"address\":"
                + "\"a.example.com\",\"port\":443,\"id\":\"x\"},"
                + "\"streamSettings\":{\"security\":\"tls\","
                + "\"tlsSettings\":{\"allowInsecure\":true}}}]}");
        String customCfg = XrayConfig.build(custom, new XrayConfig.Options());
        check("custom-import-insecure-stripped",
                !customCfg.contains("allowInsecure"));
        custom.params.put("user_allow_insecure", "1");
        check("custom-consent-keeps-insecure",
                XrayConfig.build(custom, new XrayConfig.Options())
                        .contains("allowInsecure"));

        Profile prefixed = vless("");
        prefixed.params.put("wg_iface_user_allow_insecure", "1");
        prefixed.params.put("detour_param_user_allow_insecure", "1");
        check("prefixed-consent-keys-stripped",
                prefixed.stripUserAllowInsecure()
                        && prefixed.params.size() == 2);
        // ---- StoreData: copy isolation, selected, clamps, caps
        StoreData.Data d = new StoreData.Data();
        Profile p1 = vless(""); p1.pingMs = 42;
        d.profiles.add(p1);
        d.subscriptions.add(new Subscription("https://sub.example.com/x"));
        Routing.Rule rule = new Routing.Rule("r", Routing.ACTION_DIRECT);
        rule.domains.add("domain:example.org");
        d.rules.add(rule);
        d.perApp.setMode(Routing.PER_APP_DISALLOW);
        d.perApp.packages.add("com.example.app");
        d.selectedId = p1.id;
        StoreData.Data copy = d.copy();
        copy.profiles.get(0).name = "mutated";
        copy.profiles.get(0).params.put("security", "none");
        copy.profiles.clear();
        copy.subscriptions.get(0).title = "mutated";
        copy.rules.get(0).domains.clear();
        copy.perApp.packages.clear();
        copy.perApp.setMode(Routing.PER_APP_OFF);
        check("data-copy-immutable", d.profiles.size() == 1
                && !"mutated".equals(d.profiles.get(0).name)
                && "tls".equals(d.profiles.get(0).param("security"))
                && !"mutated".equals(d.subscriptions.get(0).title)
                && d.rules.get(0).domains.size() == 1
                && d.perApp.packages.size() == 1
                && Routing.PER_APP_DISALLOW.equals(d.perApp.mode));
        StoreData.Data back = StoreData.decode(StoreData.encode(d));
        check("selected-id-roundtrip", p1.id.equals(back.selectedId));
        check("perapp-lastmode-roundtrip",
                Routing.PER_APP_DISALLOW.equals(back.perApp.mode)
                        && Routing.PER_APP_DISALLOW.equals(back.perApp.lastMode));
        check("future-version-helper",
                StoreData.isFutureVersion("{\"version\":99}")
                        && !StoreData.isFutureVersion("{\"version\":2}")
                        && !StoreData.isFutureVersion("not json"));
        StringBuilder many = new StringBuilder("{\"version\":2,"
                + "\"subscriptions\":[");
        for (int i = 0; i < 250; i++) {
            if (i > 0) many.append(',');
            many.append("{\"url\":\"https://s").append(i)
                    .append(".example.com/x\"}");
        }
        many.append("],\"rules\":[");
        for (int i = 0; i < 600; i++) {
            if (i > 0) many.append(',');
            many.append("{\"id\":\"r").append(i)
                    .append("\",\"action\":\"bogus\",\"domains\":[null,7,"
                    + "\"domain:a.example.com\"],\"network\":\"sctp\"}");
        }
        many.append("]}");
        StoreData.Data capped = StoreData.decode(many.toString());
        check("decode-caps-subs-rules", capped.subscriptions.size() == 200
                && capped.rules.size() == 500 && capped.droppedRecords > 0);
        check("rule-invalid-fields-normalized",
                Routing.ACTION_PROXY.equals(capped.rules.get(0).action)
                        && capped.rules.get(0).network.isEmpty()
                        && capped.rules.get(0).domains.size() == 1);
        StoreData.Data clamped = StoreData.decode(
                "{\"version\":2,\"freeUpdatedAt\":99999999999999,"
                + "\"profiles\":[{\"protocol\":\"vless\","
                + "\"address\":\"a.example.com\",\"port\":443,"
                + "\"credential\":\"x\",\"params\":{},\"ping\":99999999,"
                + "\"tcpPing\":-99,\"lastPingKind\":\"bogus\"},"
                + "{\"protocol\":\"vless\",\"address\":\"\","
                + "\"port\":0,\"credential\":\"x\",\"params\":{}}]}");
        check("decode-clamps-and-drops-invalid", clamped.profiles.size() == 1
                && clamped.profiles.get(0).pingMs == 600_000L
                && clamped.profiles.get(0).tcpPingMs == -2
                && clamped.profiles.get(0).lastPingKind.isEmpty()
                && clamped.freeUpdatedAt == 0
                && clamped.droppedRecords >= 1);
        // Legacy migration: selected mapping, dropped counted,
        // imported consent stripped.
        String link = "vless://11111111-2222-3333-4444-555555555555"
                + "@a.example.com:8443?security=tls&user_allow_insecure=1#one";
        String legacy = "[{\"link\":\"" + link + "\",\"ping\":55},"
                + "{\"link\":\"not-a-link\"}]";
        String legacySel = Integer.toHexString(link.hashCode()) + "-8443";
        StoreData.Data migrated = StoreData.migrateLegacy(
                legacy, "", legacySel);
        check("legacy-migration-p0", migrated.profiles.size() == 1
                && migrated.selectedId.equals(migrated.profiles.get(0).id)
                && migrated.droppedRecords >= 1
                && !migrated.profiles.get(0).userAllowInsecure());

        // ---- Routing per-app
        Routing.PerApp pa = new Routing.PerApp();
        pa.setMode(Routing.PER_APP_DISALLOW);
        pa.setMode(Routing.PER_APP_OFF);
        pa.enable();
        check("perapp-previous-mode-restored",
                Routing.PER_APP_DISALLOW.equals(pa.mode));
        check("perapp-legacy-mode-aliases",
                Routing.PER_APP_ALLOW.equals(Routing.normalizePerAppMode("only"))
                        && Routing.PER_APP_DISALLOW.equals(
                                Routing.normalizePerAppMode("bypass"))
                        && Routing.PER_APP_OFF.equals(
                                Routing.normalizePerAppMode("")));
        Routing.PerApp ownOnly = new Routing.PerApp();
        ownOnly.mode = Routing.PER_APP_ALLOW;
        ownOnly.packages.addAll(Arrays.asList(
                "com.ali.icyng", "not a package", "com.example.app",
                "com.example.app"));
        check("perapp-candidates-filtered",
                Routing.perAppCandidates(ownOnly, "com.ali.icyng").size() == 1);
        ownOnly.packages.removeIf("com.example.app"::equals);
        check("perapp-own-only-is-empty-allow",
                "perapp-empty-allow".equals(Routing.perAppIssue(
                        ownOnly, false, "com.ali.icyng")));
        check("perapp-proxy-only-issue",
                "perapp-proxy-only".equals(Routing.perAppIssue(pa, true)));
        Routing.PerApp weird = new Routing.PerApp();
        weird.mode = "sometimes";
        check("perapp-unknown-mode-reported",
                "perapp-mode".equals(Routing.perAppIssue(weird, false)));
        check("ip-literal-checks", Routing.isIpv4Literal("172.19.0.1")
                && !Routing.isIpv4Literal("999.1.1.1")
                && Routing.isIpLiteral("fdfe:dcba:9876::1")
                && !Routing.isIpLiteral("dns.example.com"));

        // ---- Xray DNS scoping + option clamps
        XrayConfig.Options o = new XrayConfig.Options();
        o.dnsServer = "8.8.8.8";
        String dnsCfg = XrayConfig.build(vless(""), o);
        check("dns-no-duplicate-second",
                dnsCfg.contains("\"servers\":[\"8.8.8.8\"]"));
        o.directDns = "9.9.9.9";
        dnsCfg = XrayConfig.build(vless(""), o);
        check("direct-dns-scoped", dnsCfg.contains(
                "\"address\":\"9.9.9.9\",\"domains\":"
                + "[\"geosite:category-ir\",\"domain:.ir\"],"
                + "\"skipFallback\":true")
                && !dnsCfg.contains("\"8.8.8.8\",\"9.9.9.9\""));
        o.localDns = true;
        dnsCfg = XrayConfig.build(vless(""), o);
        check("local-dns-scoped", dnsCfg.contains(
                "\"address\":\"localhost\",\"domains\":[\"domain:local\"")
                && !dnsCfg.contains(",\"localhost\"]"));
        check("dns-warnings", XrayConfig.dnsWarnings(o)
                .containsAll(Arrays.asList(
                        "direct-dns-scoped", "local-dns-scoped")));
        o.proxyOnly = true; o.dnsInsideTunnel = false;
        o.dnsServer = "https://dns.example.com/dns-query";
        check("dns-warnings-proxyonly-outside-fallback",
                XrayConfig.dnsWarnings(o).containsAll(Arrays.asList(
                        "proxy-only-no-tun", "dns-outside-tunnel",
                        "tun-dns-fallback")));
        check("tun-dns-server", "1.1.1.1".equals(
                        XrayConfig.tunDnsServer("https://dns.example.com"))
                && "8.8.8.8".equals(XrayConfig.tunDnsServer("8.8.8.8"))
                && "fdfe::1".equals(XrayConfig.tunDnsServer("fdfe::1")));
        XrayConfig.Options bad = new XrayConfig.Options();
        bad.mtu = 99999; bad.socksPort = 80; bad.httpPort = 80;
        bad.balancerStrategy = "bogus"; bad.dnsMode = "dot";
        bad.observatoryIntervalSec = 99999;
        XrayConfig.clampOptions(bad);
        check("options-clamped", bad.mtu == 1400
                && bad.socksPort == 10808 && bad.httpPort == 10809
                && bad.balancerStrategy.isEmpty()
                && "plain".equals(bad.dnsMode)
                && bad.observatoryIntervalSec == 180);
        // Building with clamped-bad options must not throw.
        boolean built = true;
        try { XrayConfig.build(vless(""), bad); }
        catch (RuntimeException e) { built = false; }
        check("build-with-stored-bad-options", built);

        // Settings validation + direct stats (notification/widget)
        check("dns-setting-validation",
                XrayConfig.isValidDnsSetting("8.8.8.8", "plain", false)
                        && XrayConfig.isValidDnsSetting("", "plain", true)
                        && !XrayConfig.isValidDnsSetting("", "plain", false)
                        && !XrayConfig.isValidDnsSetting(
                                "tls://8.8.8.8", "plain", false)
                        && !XrayConfig.isValidDnsSetting(
                                "not a host", "plain", false));
        check("dns-hosts-validation",
                XrayConfig.isValidDnsHosts("a.example=1.2.3.4,b.example=::1")
                        && XrayConfig.isValidDnsHosts("")
                        && !XrayConfig.isValidDnsHosts("a.example=999.1.1.1")
                        && !XrayConfig.isValidDnsHosts("no-equals"));
        long[] direct = XrayConfig.statsDeltaForTag(
                "proxy,uplink,100;proxy,downlink,200;"
                + "direct,uplink,30;direct,downlink,40;"
                + "direct,downlink,-5;chain,downlink,999", "direct");
        check("direct-stats-delta", direct[0] == 30 && direct[1] == 40);
        check("direct-stats-empty", XrayConfig.statsDeltaForTag(
                "", "direct")[0] == 0
                && XrayConfig.statsDeltaForTag(null, "direct")[1] == 0);
        // Six themes (Ali), each resolves to a palette
        boolean themesOk = true;
        for (String id : new String[]{"blue", "teal", "violet",
                "amber", "amoled", "rose"}) {
            if (Theme.palette(id, true) == null
                    || Theme.palette(id, false) == null) themesOk = false;
        }
        check("six-themes-resolve", themesOk);

        // --- free ping: sequential, real order, cancel discards ---
        {
            java.util.List<Profile> ps = new ArrayList<>();
            for (int i = 0; i < 5; i++) {
                ps.add(Profile.parse("vless://u@h" + i + ".example:443#n" + i));
            }
            int[] inFlight = {0}; int[] maxInFlight = {0};
            java.util.List<String> order = new ArrayList<>();
            int delivered = FreeConfigs.testSequentially(ps, q -> {
                inFlight[0]++;
                maxInFlight[0] = Math.max(maxInFlight[0], inFlight[0]);
                inFlight[0]--;
                return 10L;
            }, () -> false, (q, ms) -> order.add(q.name + ":" + ms));
            check("free-ping-sequential-one-by-one",
                    delivered == 5 && maxInFlight[0] == 1
                    && order.size() == 5 && order.get(0).startsWith("n0")
                    && order.get(4).startsWith("n4"));
            boolean[] cancel = {false};
            java.util.List<Long> got = new ArrayList<>();
            int d2 = FreeConfigs.testSequentially(ps, q -> {
                if (got.size() == 2) cancel[0] = true;
                return 20L;
            }, () -> cancel[0], (q, ms) -> got.add(ms));
            check("free-ping-cancel-discards-and-stops",
                    d2 == 2 && got.size() == 2);
            int d3 = FreeConfigs.testSequentially(ps,
                    q -> { throw new RuntimeException("x"); },
                    () -> true, (q, ms) -> got.add(ms));
            check("free-ping-cancelled-before-start-delivers-none",
                    d3 == 0 && got.size() == 2);
        }

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
}
