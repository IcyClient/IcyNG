package com.ali.icyng;
import java.util.*;
public class V242RoutingTest {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    // ---- custom config helpers (style of V239Test) ----
    static Map<String,Object> rule(Object... kv){
        Map<String,Object> r=new LinkedHashMap<>();
        r.put("type","field");
        for(int i=0;i+1<kv.length;i+=2) r.put((String)kv[i],kv[i+1]);
        return r;
    }
    static boolean customRejected(List<Object> rules, List<Object> bals){
        Map<String,Object> cfg=new LinkedHashMap<>();
        List<Object> obs=new ArrayList<>();
        Map<String,Object> proxy=new LinkedHashMap<>();
        proxy.put("protocol","vless"); proxy.put("tag","proxy"); obs.add(proxy);
        Map<String,Object> direct=new LinkedHashMap<>();
        direct.put("protocol","freedom"); direct.put("tag","direct"); obs.add(direct);
        cfg.put("outbounds",obs);
        Map<String,Object> routing=new LinkedHashMap<>();
        routing.put("rules",rules);
        if(bals!=null) routing.put("balancers",bals);
        cfg.put("routing",routing);
        try { XrayConfig.rejectCatchAllDirect(cfg); return false; }
        catch (IllegalArgumentException e) { return true; }
    }
    static List<Object> rules(Map<String,Object>... rs){
        return new ArrayList<>(Arrays.asList(rs));
    }
    // ---- user routing helpers ----
    static Routing.Rule rr(String name,String action,String[] domains,
            String[] ips,String ports,String network){
        Routing.Rule r=new Routing.Rule(name,action);
        if(domains!=null) r.domains.addAll(Arrays.asList(domains));
        if(ips!=null) r.ips.addAll(Arrays.asList(ips));
        r.ports=ports; r.network=network;
        return r;
    }
    static Map<String,Object> ruleMap(String[] domains,String[] ips,
            String ports,String network){
        Map<String,Object> m=new LinkedHashMap<>();
        m.put("name","bk"); m.put("action","direct"); m.put("enabled",true);
        m.put("domains",domains==null?new ArrayList<>():Arrays.asList(domains));
        m.put("ips",ips==null?new ArrayList<>():Arrays.asList(ips));
        m.put("ports",ports); m.put("network",network);
        return m;
    }
    public static void main(String[] a){
        // ===== custom config: split-port + source TUN / all-source =====
        // First port half excludes 53 so rejection is proven by the
        // catch-all union, not the separate DNS-direct rule.
        check("custom-split-ports", customRejected(rules(
            rule("port","1-52,54-32767","outboundTag","direct"),
            rule("port","32768-65535","outboundTag","direct")), null));
        check("custom-split-ports-source-tun", customRejected(rules(
            rule("port","1-52,54-32767","source",Arrays.asList("172.19.0.1"),
                "outboundTag","direct"),
            rule("port","32768-65535","source",Arrays.asList("172.19.0.1"),
                "outboundTag","direct")), null));
        check("custom-split-ports-source-tun-subnet-broader",
            customRejected(rules(
            rule("port","1-52,54-32767","source",Arrays.asList("172.19.0.0/30"),
                "outboundTag","direct"),
            rule("port","32768-65535","source",Arrays.asList("172.16.0.0/12"),
                "outboundTag","direct")), null));
        check("custom-split-ports-source-all", customRejected(rules(
            rule("port","1-52,54-32767","source",Arrays.asList("0.0.0.0/0"),
                "outboundTag","direct"),
            rule("port","32768-65535","source",Arrays.asList("0.0.0.0/0"),
                "outboundTag","direct")), null));
        check("custom-split-ports-source-tun-v6", customRejected(rules(
            rule("port","1-52,54-32767","source",
                Arrays.asList("fdfe:dcba:9876::1"),"outboundTag","direct"),
            rule("port","32768-65535","source",
                Arrays.asList("fdfe:dcba:9876::/126"),"outboundTag","direct")),
            null));
        check("custom-split-ports-source-geoip-private",
            customRejected(rules(
            rule("port","1-52,54-32767","source",Arrays.asList("geoip:private"),
                "outboundTag","direct"),
            rule("port","32768-65535","source",Arrays.asList("geoip:private"),
                "outboundTag","direct")), null));
        check("custom-source-tun-single", customRejected(rules(
            rule("source",Arrays.asList("172.19.0.1"),
                "outboundTag","direct")), null));
        check("custom-source-tun-subnet-single", customRejected(rules(
            rule("source",Arrays.asList("172.19.0.0/30"),
                "outboundTag","direct")), null));
        check("custom-source-all-single", customRejected(rules(
            rule("source",Arrays.asList("::/0"),"outboundTag","direct")),
            null));
        check("custom-source-tun-tcp-single", customRejected(rules(
            rule("source",Arrays.asList("172.19.0.1"),"network","tcp",
                "outboundTag","direct")), null));
        check("custom-localip-tun-single", customRejected(rules(
            rule("localIP",Arrays.asList("172.19.0.1"),
                "outboundTag","direct")), null));
        check("custom-split-ports-regexp-beside-scoped",
            customRejected(rules(
            rule("port","1-52,54-32767","domain",
                Arrays.asList("regexp:.*","domain:example.com"),
                "outboundTag","direct"),
            rule("port","32768-65535","domain",
                Arrays.asList("regexp:.*","domain:example.com"),
                "outboundTag","direct")), null));
        check("custom-split-ports-geoip-all-beside-scoped",
            customRejected(rules(
            rule("port","1-52,54-32767","ip",
                Arrays.asList("geoip:all","geoip:ir"),"outboundTag","direct"),
            rule("port","32768-65535","ip",
                Arrays.asList("geoip:all","geoip:ir"),"outboundTag","direct")),
            null));
        Map<String,Object> bal=new LinkedHashMap<>();
        bal.put("tag","bal"); bal.put("selector",Arrays.asList("direct"));
        check("custom-split-ports-source-tun-balancer",
            customRejected(rules(
            rule("port","1-52,54-32767","source",Arrays.asList("172.19.0.1"),
                "outboundTag","direct"),
            rule("port","32768-65535","source",Arrays.asList("172.19.0.1"),
                "balancerTag","bal")), Arrays.asList(bal)));
        // ===== custom config: legitimate scoped direct stays =====
        check("custom-geoip-ir-ok", !customRejected(rules(
            rule("ip",Arrays.asList("geoip:ir"),"outboundTag","direct")),
            null));
        check("custom-domain-ok", !customRejected(rules(
            rule("domain",Arrays.asList("domain:example.com"),
                "outboundTag","direct")), null));
        check("custom-split-ports-domain-scoped-ok", !customRejected(rules(
            rule("port","1-52,54-32767","domain",
                Arrays.asList("domain:example.com"),"outboundTag","direct"),
            rule("port","32768-65535","domain",
                Arrays.asList("domain:example.com"),"outboundTag","direct")),
            null));
        check("custom-split-ports-geoip-ir-ok", !customRejected(rules(
            rule("port","1-52,54-32767","ip",Arrays.asList("geoip:ir"),
                "outboundTag","direct"),
            rule("port","32768-65535","ip",Arrays.asList("geoip:ir"),
                "outboundTag","direct")), null));
        check("custom-source-lan-ok", !customRejected(rules(
            rule("source",Arrays.asList("192.168.1.0/24"),
                "outboundTag","direct")), null));
        check("custom-split-ports-source-lan-ok", !customRejected(rules(
            rule("port","1-52,54-32767","source",Arrays.asList("192.168.1.0/24"),
                "outboundTag","direct"),
            rule("port","32768-65535","source",
                Arrays.asList("192.168.1.0/24"),"outboundTag","direct")),
            null));
        check("custom-source-tun-geoip-ir-ok", !customRejected(rules(
            rule("source",Arrays.asList("172.19.0.1"),
                "ip",Arrays.asList("geoip:ir"),"outboundTag","direct")),
            null));
        check("custom-source-tun-domain-ok", !customRejected(rules(
            rule("source",Arrays.asList("172.19.0.1"),
                "domain",Arrays.asList("domain:example.com"),
                "outboundTag","direct")), null));
        check("custom-source-tun-port443-ok", !customRejected(rules(
            rule("source",Arrays.asList("172.19.0.1"),"port","443",
                "outboundTag","direct")), null));
        check("custom-regexp-scoped-ok", !customRejected(rules(
            rule("domain",Arrays.asList("regexp:.*\\.ir$"),
                "outboundTag","direct")), null));
        check("custom-split-ports-proxy-ok", !customRejected(rules(
            rule("port","1-52,54-32767","source",Arrays.asList("172.19.0.1"),
                "outboundTag","proxy"),
            rule("port","32768-65535","source",Arrays.asList("172.19.0.1"),
                "outboundTag","proxy")), null));

        // ===== user routing: universal beside scoped =====
        Routing.Rule rx=rr("rx","direct",
            new String[]{"regexp:.*","domain:example.com"},null,"","");
        check("routing-regexp-beside-scoped",
            "catch-all-direct".equals(Routing.validate(rx))
            && Routing.isCatchAll(rx));
        check("routing-regexp-beside-scoped-frommap-disabled",
            !Routing.Rule.fromMap(ruleMap(
                new String[]{"regexp:.*","domain:example.com"},
                null,"","")).enabled);
        Routing.Rule ga=rr("ga","direct",null,
            new String[]{"geoip:all","geoip:ir"},"","");
        check("routing-geoip-all-beside-scoped",
            "catch-all-direct".equals(Routing.validate(ga)));
        check("routing-geoip-all-frommap-disabled",
            !Routing.Rule.fromMap(ruleMap(null,
                new String[]{"geoip:all","geoip:ir"},"","")).enabled);
        Routing.Rule halvesBeside=rr("hb","direct",null,
            new String[]{"0.0.0.0/1","128.0.0.0/1","geoip:ir"},"","");
        check("routing-cidr-halves-beside-geoip-ir",
            "catch-all-direct".equals(Routing.validate(halvesBeside)));
        // ===== user routing: CIDR x network union =====
        Routing.Rule ht=rr("ht","direct",null,
            new String[]{"0.0.0.0/1","128.0.0.0/1"},"","tcp");
        Routing.Rule hu=rr("hu","direct",null,
            new String[]{"0.0.0.0/1","128.0.0.0/1"},"","udp");
        List<Routing.Rule> halvesNet=new ArrayList<>(Arrays.asList(ht,hu));
        check("routing-cidr-halves-tcp-udp",
            "catch-all-direct".equals(Routing.validateAll(halvesNet)));
        check("routing-cidr-halves-tcp-udp-disabled",
            Routing.disableCatchAllUnion(halvesNet)==2
            && !ht.enabled && !hu.enabled);
        Routing.Rule q1=rr("q1","direct",null,new String[]{"0.0.0.0/1"},"","tcp");
        Routing.Rule q2=rr("q2","direct",null,new String[]{"128.0.0.0/1"},"","tcp");
        Routing.Rule q3=rr("q3","direct",null,new String[]{"0.0.0.0/1"},"","udp");
        Routing.Rule q4=rr("q4","direct",null,new String[]{"128.0.0.0/1"},"","udp");
        Routing.Rule scopedDom=rr("sd","direct",
            new String[]{"domain:example.com"},null,"","");
        List<Routing.Rule> quarters=new ArrayList<>(
            Arrays.asList(q1,q2,q3,q4,scopedDom));
        check("routing-cidr-quarters-network",
            "catch-all-direct".equals(Routing.validateAll(quarters)));
        check("routing-cidr-quarters-disabled-scoped-stays",
            Routing.disableCatchAllUnion(quarters)==4
            && !q1.enabled && !q4.enabled && scopedDom.enabled);
        Routing.Rule h6t=rr("h6t","direct",null,
            new String[]{"::/1","8000::/1"},"","tcp");
        Routing.Rule h6u=rr("h6u","direct",null,
            new String[]{"::/1","8000::/1"},"","udp");
        check("routing-cidr6-halves-tcp-udp",
            "catch-all-direct".equals(
                Routing.validateAll(Arrays.asList(h6t,h6u))));
        // CIDR half x port half quarters
        List<Routing.Rule> cross=Arrays.asList(
            rr("c1","direct",null,new String[]{"0.0.0.0/1"},"1-32767",""),
            rr("c2","direct",null,new String[]{"0.0.0.0/1"},"32768-65535",""),
            rr("c3","direct",null,new String[]{"128.0.0.0/1"},"1-32767",""),
            rr("c4","direct",null,new String[]{"128.0.0.0/1"},"32768-65535",""));
        check("routing-cidr-port-cross-quarters",
            "catch-all-direct".equals(Routing.validateAll(cross)));
        // split ports behind universal-beside-scoped categories
        check("routing-split-ports-regexp-beside-scoped",
            "catch-all-direct".equals(Routing.validateAll(Arrays.asList(
                rr("s1","direct",
                    new String[]{"regexp:.*","domain:example.com"},
                    null,"1-32767",""),
                rr("s2","direct",
                    new String[]{"regexp:.*","domain:example.com"},
                    null,"32768-65535","")))));
        check("routing-split-ports-geoip-all-beside-scoped",
            "catch-all-direct".equals(Routing.validateAll(Arrays.asList(
                rr("s3","direct",null,
                    new String[]{"geoip:all","geoip:ir"},"1-32767",""),
                rr("s4","direct",null,
                    new String[]{"geoip:all","geoip:ir"},"32768-65535","")))));
        // backup decode path: quarters survive fromMap, union disables
        List<Routing.Rule> backup=new ArrayList<>();
        backup.add(Routing.Rule.fromMap(ruleMap(null,
            new String[]{"0.0.0.0/1"},"","tcp")));
        backup.add(Routing.Rule.fromMap(ruleMap(null,
            new String[]{"128.0.0.0/1"},"","tcp")));
        backup.add(Routing.Rule.fromMap(ruleMap(null,
            new String[]{"0.0.0.0/1"},"","udp")));
        backup.add(Routing.Rule.fromMap(ruleMap(null,
            new String[]{"128.0.0.0/1"},"","udp")));
        check("routing-backup-quarters-enabled-then-disabled",
            backup.stream().allMatch(r->r.enabled)
            && Routing.disableCatchAllUnion(backup)==4
            && backup.stream().noneMatch(r->r.enabled));
        // ===== user routing: legitimate scoped direct stays =====
        Routing.Rule ir=rr("ir","direct",null,new String[]{"geoip:ir"},"","");
        check("routing-geoip-ir-ok", Routing.validate(ir).isEmpty());
        List<Routing.Rule> presets=new ArrayList<>(
            Routing.presetIranDirectRules());
        presets.add(Routing.presetLanDirect());
        check("routing-presets-ok", Routing.validateAll(presets).isEmpty()
            && Routing.disableCatchAllUnion(presets)==0
            && presets.stream().allMatch(r->r.enabled));
        Routing.Rule dom=rr("dom","direct",
            new String[]{"domain:example.com"},null,"","");
        check("routing-domain-ok", Routing.validate(dom).isEmpty());
        check("routing-split-ports-domain-scoped-ok",
            Routing.validateAll(Arrays.asList(
                rr("d1","direct",new String[]{"domain:example.com"},
                    null,"1-32767",""),
                rr("d2","direct",new String[]{"domain:example.com"},
                    null,"32768-65535",""))).isEmpty());
        check("routing-regexp-geoip-ir-ok", Routing.validate(rr("rg",
            "direct",new String[]{"regexp:.*"},
            new String[]{"geoip:ir"},"","")).isEmpty());
        check("routing-regexp-port443-ok", Routing.validate(rr("rp",
            "direct",new String[]{"regexp:.*"},null,"443","")).isEmpty());
        check("routing-geoip-all-port443-ok", Routing.validate(rr("gp",
            "direct",null,new String[]{"geoip:all"},"443","")).isEmpty());
        check("routing-halves-domain-scoped-ok",
            Routing.validate(rr("hd","direct",
                new String[]{"domain:example.com"},
                new String[]{"0.0.0.0/1","128.0.0.0/1"},"","tcp"))
                .isEmpty()
            && Routing.validateAll(Arrays.asList(
                rr("hd1","direct",new String[]{"domain:example.com"},
                    new String[]{"0.0.0.0/1","128.0.0.0/1"},"","tcp"),
                rr("hd2","direct",new String[]{"domain:example.com"},
                    new String[]{"0.0.0.0/1","128.0.0.0/1"},"","udp")))
                .isEmpty());
        check("routing-one-half-ok", Routing.validateAll(Arrays.asList(
            rr("oh","direct",null,new String[]{"0.0.0.0/1"},"","")))
            .isEmpty());
        check("routing-halves-incomplete-port-ok",
            Routing.validateAll(Arrays.asList(
                rr("i1","direct",null,new String[]{"0.0.0.0/1"},"",""),
                rr("i2","direct",null,new String[]{"128.0.0.0/1"},
                    "443",""))).isEmpty());
        check("routing-proxy-halves-network-ok",
            Routing.validateAll(Arrays.asList(
                rr("p1","proxy",null,
                    new String[]{"0.0.0.0/1","128.0.0.0/1"},"","tcp"),
                rr("p2","proxy",null,
                    new String[]{"0.0.0.0/1","128.0.0.0/1"},"","udp")))
                .isEmpty());
        check("routing-block-regexp-beside-scoped-ok",
            Routing.validate(rr("bl","block",
                new String[]{"regexp:.*","domain:example.com"},
                null,"","")).isEmpty());
        // build-time guard: union rules never reach the core even
        // if each passed single-rule UI validation
        Profile vp=Profile.parse(
            "vless://11111111-1111-1111-1111-111111111111@a.example:443"
            +"?security=tls#a");
        XrayConfig.Options bo=new XrayConfig.Options();
        bo.customRules=new ArrayList<>(Arrays.asList(
            rr("b1","direct",null,new String[]{"0.0.0.0/1"},"","tcp"),
            rr("b2","direct",null,new String[]{"128.0.0.0/1"},"","tcp"),
            rr("b3","direct",null,new String[]{"0.0.0.0/1"},"","udp"),
            rr("b4","direct",null,new String[]{"128.0.0.0/1"},"","udp")));
        boolean buildThrew=false;
        try { XrayConfig.build(vp,bo); }
        catch (IllegalArgumentException e) { buildThrew=true; }
        check("routing-build-guard-quarters", buildThrew);
        XrayConfig.Options bo2=new XrayConfig.Options();
        bo2.customRules=new ArrayList<>(Arrays.asList(
            rr("ok","direct",null,new String[]{"geoip:ir"},"",""),
            rr("ok2","direct",new String[]{"domain:example.com"},
                null,"","")));
        check("routing-build-scoped-ok",
            XrayConfig.build(vp,bo2).contains("geoip:ir"));
        System.out.println("V242RoutingTest: "+passed+" PASS, "+failed+" FAIL");
        if(failed>0) System.exit(1);
    }
}
