package com.ali.icyng;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Synthetic-only routing/config/health tests. */
public class RoutingTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }
    static Profile vless(String host, long ping) {
        Profile p = Profile.parse("vless://11111111-2222-3333-4444-555555555555@"
                + host + ":443?security=tls&sni=" + host + "#" + host);
        p.pingMs = ping;
        return p;
    }

    public static void main(String[] args) {
        // Offline evaluator
        Routing.Rule directExample = new Routing.Rule("ex", Routing.ACTION_DIRECT);
        directExample.domains.add("domain:example.com");
        Routing.Rule blockAdsKw = new Routing.Rule("ads", Routing.ACTION_BLOCK);
        blockAdsKw.domains.add("keyword:ads");
        Routing.Rule lan = Routing.presetLanDirect();
        Routing.Rule quic = Routing.presetBlockQuic();
        Routing.Rule iran = Routing.presetIranDirect();
        List<Routing.Rule> rules = Arrays.asList(quic, directExample, blockAdsKw, lan, iran);

        check("eval suffix direct", Routing.ACTION_DIRECT.equals(
                Routing.evaluate(rules, "www.example.com", "", 443, "tcp").action));
        check("eval keyword block", Routing.ACTION_BLOCK.equals(
                Routing.evaluate(rules, "ads.tracker.net", "", 443, "tcp").action));
        check("eval block quic udp443", Routing.ACTION_BLOCK.equals(
                Routing.evaluate(rules, "example.org", "", 443, "udp").action));
        check("eval quic rule not tcp (geo presets pending, not block)",
                !Routing.ACTION_BLOCK.equals(
                        Routing.evaluate(rules, "example.org", "", 443, "tcp").action));
        check("eval lan private direct", Routing.ACTION_DIRECT.equals(
                Routing.evaluate(rules, "", "192.168.1.5", 80, "tcp").action));
        check("eval geo core decides", Routing.evaluate(rules, "site.ir", "", 443, "tcp").verdict
                == Routing.Verdict.GEO_CORE_DECIDES
                || Routing.evaluate(rules, "site.ir", "", 443, "tcp").action.equals(Routing.ACTION_DIRECT));
        check("eval default proxy", Routing.ACTION_PROXY.equals(
                Routing.evaluate(Arrays.asList(directExample, blockAdsKw), "unrelated.org", "8.8.8.8", 443, "tcp").action));
        check("cidr v4", Routing.cidrMatches("10.0.0.0/8", "10.20.30.40")
                && !Routing.cidrMatches("10.0.0.0/8", "11.0.0.1"));
        check("cidr v6", Routing.cidrMatches("fd00::/8", "fd12:3456::1")
                && !Routing.cidrMatches("fd00::/8", "fe80::1"));
        check("port ranges", Routing.portMatches("80,443,1000-2000", 1500)
                && !Routing.portMatches("80,443", 8443));
        check("rule validate", Routing.validate(directExample).isEmpty()
                && !Routing.validate(new Routing.Rule("x", "bogus")).isEmpty());

        // Config: custom rules order + presets + block QUIC
        XrayConfig.Options o = new XrayConfig.Options();
        o.customRules = new ArrayList<>(Arrays.asList(directExample));
        o.blockQuic = true;
        o.blockAds = true;
        o.iranBypass = true;
        String cfg = XrayConfig.build(vless("a.example.com", 10), o);
        int iQuic = cfg.indexOf("\"network\":\"udp\"");
        int iCustom = cfg.indexOf("domain:example.com");
        int iAds = cfg.indexOf("geosite:category-ads-all");
        int iFinal = cfg.lastIndexOf("\"outboundTag\":\"proxy\"");
        check("config rule order quic<custom<ads<final",
                iQuic >= 0 && iQuic < iCustom && iCustom < iAds && iAds < iFinal);
        check("config geo private direct", cfg.contains("geoip:private"));
        check("config tun mtu default", cfg.contains("\"mtu\":1400"));
        check("config http loopback inbound", cfg.contains("\"tag\":\"http-in\"")
                && cfg.contains("\"listen\":\"127.0.0.1\""));

        // DNS modes + DoT rejection + MTU wired
        XrayConfig.Options doh = new XrayConfig.Options();
        doh.dnsServer = "1.1.1.1"; doh.dnsMode = "doh"; doh.mtu = 1400;
        String dohCfg = XrayConfig.build(vless("a.example.com", 10), doh);
        check("doh dns + mtu wired", dohCfg.contains("https://1.1.1.1/dns-query")
                && dohCfg.contains("\"mtu\":1400"));
        boolean dotThrew = false;
        try { XrayConfig.normalizeDns("tls://1.1.1.1", "plain"); }
        catch (IllegalArgumentException e) { dotThrew = true; }
        check("dot rejected honestly", dotThrew);
        check("tcp dns", "tcp://9.9.9.9".equals(XrayConfig.normalizeDns("9.9.9.9", "tcp")));

        // Proxy-only: no TUN, socks+http loopback
        XrayConfig.Options po = new XrayConfig.Options();
        po.proxyOnly = true;
        String poCfg = XrayConfig.build(vless("a.example.com", 10), po);
        check("proxy-only no tun", !poCfg.contains("\"protocol\":\"tun\"")
                && poCfg.contains("\"tag\":\"socks-in\"") && poCfg.contains("\"tag\":\"http-in\""));

        // Allow-LAN: no-auth 0.0.0.0 inbounds, only when enabled
        XrayConfig.Options lanO = new XrayConfig.Options();
        String lanOff = XrayConfig.build(vless("a.example.com", 10), lanO);
        check("lan off by default", !lanOff.contains("\"listen\":\"0.0.0.0\""));
        lanO.lanShare = true;
        boolean lanNoAuthRejected = false;
        try { XrayConfig.build(vless("a.example.com", 10), lanO); }
        catch (IllegalArgumentException e) { lanNoAuthRejected = true; }
        check("lan share without auth rejected", lanNoAuthRejected);
        lanO.proxyUser = "u"; lanO.proxyPass = "p";
        String lanCfg = XrayConfig.build(vless("a.example.com", 10), lanO);
        check("lan share auth inbounds", lanCfg.contains("\"listen\":\"0.0.0.0\"")
                && lanCfg.contains("\"auth\":\"password\""));

        // Chain via dialerProxy
        XrayConfig.Options chainO = new XrayConfig.Options();
        chainO.chainProfile = Profile.parse("socks5://u:p@chain.example.com:1080#chain");
        String chainCfg = XrayConfig.build(vless("a.example.com", 10), chainO);
        check("chain dialerProxy", chainCfg.contains("\"dialerProxy\":\"chain\"")
                && chainCfg.contains("\"tag\":\"chain\""));

        // Policy-group balancer + observatory
        XrayConfig.Options bal = new XrayConfig.Options();
        bal.balancerStrategy = "leastPing";
        bal.pool = new ArrayList<>(Arrays.asList(
                vless("slow.example.com", 300), vless("fast.example.com", 50),
                vless("mid.example.com", 150)));
        String balCfg = XrayConfig.build(bal.pool.get(0), bal);
        check("balancer observatory", balCfg.contains("\"observatory\"")
                && balCfg.contains("\"subjectSelector\":[\"proxy-\"]")
                && balCfg.contains("\"probeUrl\""));
        check("balancer leastPing + tags", balCfg.contains("\"type\":\"leastPing\"")
                && balCfg.contains("\"tag\":\"proxy-0\"") && balCfg.contains("\"tag\":\"proxy-2\"")
                && balCfg.contains("\"balancerTag\":\"pool\""));
        bal.balancerStrategy = "roundRobin";
        check("balancer roundRobin", XrayConfig.build(bal.pool.get(0), bal)
                .contains("\"type\":\"roundRobin\""));

        // Health decisions + stats sum + redaction
        check("backoff grows capped", Health.backoffMs(0) == 2000
                && Health.backoffMs(1) == 4000 && Health.backoffMs(20) == 60000);
        check("decide reconnect same", Health.decide(1, 3, true) == Health.Decision.RECONNECT_SAME);
        check("decide never auto-disconnect", Health.decide(99, 3, true) == Health.Decision.RECONNECT_SAME);
        check("decide reconnect even auto off flag", Health.decide(1, 3, false) == Health.Decision.RECONNECT_SAME);
        long[] stats = Health.sumProxyStats(
                "proxy-0,uplink,100;proxy-0,downlink,200;proxy-1,uplink,50;direct,uplink,999;proxy,downlink,25");
        check("stats sum proxy-*", stats[0] == 150 && stats[1] == 225);
        String redacted = Health.redact("connect vless://11111111-2222-3333-4444-555555555555@example.com:443?x=1 "
                + "password=hunter2 key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        check("redact link/uuid/secret/key", !redacted.contains("11111111")
                && !redacted.contains("hunter2") && !redacted.contains("AAAAAAAA")
                && redacted.contains("[redacted]"));

        // Site link normalization (per-app tab site rules)
        check("site https url", "example.com".equals(Routing.siteDomain("https://www.Example.com/path?q=1")));
        check("site bare domain", "sub.example.co".equals(Routing.siteDomain("sub.example.co")));
        check("site with port", "example.com".equals(Routing.siteDomain("http://example.com:8080/x")));
        check("site invalid", Routing.siteDomain("not a site") == null
                && Routing.siteDomain("") == null && Routing.siteDomain("localhost") == null);

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
}
