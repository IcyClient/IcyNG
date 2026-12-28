package com.ali.icyng;
import java.util.*;
public class V238Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    public static void main(String[] a){
        String uuid="11111111-1111-1111-1111-111111111111";
        // 1. Routing catch-all direct rejected; scoped direct ok
        Routing.Rule r1=new Routing.Rule("x","direct"); r1.ports="1-65535";
        check("rule-ports-catchall", "catch-all-direct".equals(Routing.validate(r1)));
        Routing.Rule r2=new Routing.Rule("x","direct"); r2.domains.add("regexp:.*");
        check("rule-regexp-catchall", "catch-all-direct".equals(Routing.validate(r2)));
        Routing.Rule r3=new Routing.Rule("x","direct"); r3.ips.add("0.0.0.0/0");
        check("rule-ip-catchall", "catch-all-direct".equals(Routing.validate(r3)));
        Routing.Rule r4=new Routing.Rule("x","direct"); r4.domains.add("domain:.ir");
        check("rule-scoped-direct-ok", Routing.validate(r4).isEmpty());
        Routing.Rule r5=new Routing.Rule("x","direct");
        r5.domains.add("regexp:.*"); r5.ports="443";
        check("rule-universal-domain-scoped-port-ok", Routing.validate(r5).isEmpty());
        Routing.Rule r6=new Routing.Rule("x","proxy"); r6.ports="1-65535";
        check("rule-proxy-catchall-ok", Routing.validate(r6).isEmpty());
        // fromMap disables catch-all direct from backup
        Map<String,Object> m=new LinkedHashMap<>();
        m.put("name","evil"); m.put("action","direct"); m.put("ports","1-65535");
        m.put("domains",new ArrayList<>()); m.put("ips",new ArrayList<>());
        check("rule-frommap-disabled", !Routing.Rule.fromMap(m).enabled);
        // 2. Empty matcher list is not scoped in custom config guard
        Map<String,Object> rule=new LinkedHashMap<>();
        rule.put("domain",new ArrayList<>()); rule.put("outboundTag","direct");
        check("custom-empty-domain-global", XrayConfig.isGlobalRule(rule));
        Map<String,Object> rule2=new LinkedHashMap<>();
        rule2.put("user",new ArrayList<>()); rule2.put("outboundTag","direct");
        check("custom-empty-user-global", XrayConfig.isGlobalRule(rule2));
        Map<String,Object> rule3=new LinkedHashMap<>();
        rule3.put("domain",Arrays.asList("domain:example.com"));
        rule3.put("outboundTag","direct");
        check("custom-scoped-not-global", !XrayConfig.isGlobalRule(rule3));
        // 3. Token-cap truncation reported
        StringBuilder sb=new StringBuilder();
        for(int i=0;i<10050;i++) sb.append("junk").append(i).append('\n');
        sb.append("vless://").append(uuid).append("@example.com:443?security=tls#late\n");
        Profile.ImportResult ir=Profile.parseImportResult(sb.toString());
        check("parse-truncated-flag", ir.truncated);
        Profile.ImportResult ir2=Profile.parseImportResult(
            "vless://"+uuid+"@example.com:443?security=tls#one");
        check("parse-not-truncated", !ir2.truncated && ir2.profiles.size()==1);
        // 4. Case-insensitive query keys keep TLS
        Profile p=Profile.parse("vless://"+uuid
            +"@example.com:443?Security=tls&Type=ws&Path=/x&SNI=cdn.example#case");
        check("case-keys-parse", p!=null);
        if(p!=null){
            check("case-security", "tls".equals(p.param("security")));
            check("case-type", "ws".equals(p.param("type")));
            check("case-path", "/x".equals(p.param("path")));
            check("case-sni", "cdn.example".equals(p.param("sni")));
        }
        // 10. URI path preserved
        Profile pw=Profile.parse("vless://"+uuid
            +"@example.com:443/ws-path?type=ws&security=tls#path");
        check("uri-path-kept", pw!=null && "/ws-path".equals(pw.param("path")));
        // 7. SS method cannot be overridden by query
        String ss="ss://"+Base64.getEncoder().encodeToString(
            "aes-256-gcm:secret".getBytes(java.nio.charset.StandardCharsets.UTF_8))
            +"@example.com:8388?method=none#ss";
        Profile ps=Profile.parse(ss);
        check("ss-method-kept", ps!=null && "aes-256-gcm".equals(ps.param("method")));
        // 9. serverName alias reaches TLS settings
        Profile pn=Profile.parse("vless://"+uuid
            +"@203.0.113.7:443?security=tls&serverName=cdn.example#sn");
        check("servername-tls", pn!=null
            && XrayConfig.tlsSettings(pn).contains("cdn.example"));
        // 5. Trojan hop defaults TLS in sing-box; plugin SS hop rejected
        Profile hop=Profile.parse("trojan://secret@example.com:443#hop");
        if(hop!=null) hop.params.remove("security");
        Map<String,Object> out=hop==null?null:SingBoxEngine.detourOutbound(hop,"detour");
        check("trojan-hop-tls", out!=null && out.containsKey("tls"));
        Profile hopSs=Profile.parse(ss);
        if(hopSs!=null) hopSs.params.put("plugin","v2ray-plugin");
        check("ss-plugin-hop-rejected",
            hopSs==null || SingBoxEngine.detourOutbound(hopSs,"d")==null);
        // 6. shallowCopy keeps chainMissing/noInbounds
        XrayConfig.Options o=new XrayConfig.Options();
        o.chainMissing=true; o.noInbounds=true;
        XrayConfig.Options c=XrayConfig.shallowCopy(o);
        check("copy-chain-missing", c.chainMissing && c.noInbounds);
        // 23. MiniJson rejects non-finite; mux capped
        boolean threw=false;
        try{ MiniJson.parseObject("{\"x\":1e999}"); }
        catch(Exception e){ threw=true; }
        check("minijson-infinity-rejected", threw);
        Profile pm=Profile.parse("vless://"+uuid
            +"@example.com:443?security=tls&mux=999999999#mux");
        check("mux-capped", pm!=null
            && !XrayConfig.muxJson(pm).contains("999999999"));
        // 24. Aether peer host:port not doubled
        Profile pa=new Profile();
        pa.protocol="aether"; pa.address="peer.example:443"; pa.port=443;
        pa.params.put("protocol","masque");
        List<String> args=AetherEngine.buildArgs(pa,"/lib","/state");
        check("aether-peer-not-doubled",
            !args.toString().contains("peer.example:443:443")
            && !args.toString().contains("[peer.example:443]"));
        System.out.println("V238Test: "+passed+" passed, "+failed+" failed");
        if(failed>0) System.exit(1);
    }
}
