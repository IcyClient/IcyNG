package com.ali.icyng;
import java.util.*;
public class V226Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){ if(c){passed++;System.out.println("PASS "+n);}else{failed++;System.out.println("FAIL "+n);} }
    static Profile prof(String proto,String addr,int port){Profile p=new Profile();p.protocol=proto;p.address=addr;p.port=port;p.name=proto;p.id=p.computeId();return p;}
    public static void main(String[] a) throws Exception {
        // LAN auth only on LAN inbound; loopback stays noauth for probe.
        Profile v=prof("vless","example.com",443);
        v.credential="11111111-1111-1111-1111-111111111111";
        v.params.put("security","tls");
        XrayConfig.Options o=new XrayConfig.Options();
        o.lanShare=true; o.proxyUser="u"; o.proxyPass="p";
        String cfg=XrayConfig.build(v,o);
        int socksIn=cfg.indexOf("\"tag\":\"socks-in\"");
        int socksLan=cfg.indexOf("\"tag\":\"socks-lan\"");
        check("loopback-noauth", cfg.substring(socksIn,socksLan).contains("\"auth\":\"noauth\""));
        check("lan-auth", cfg.substring(socksLan).contains("\"auth\":\"password\""));
        // user without pass rejected
        boolean threw=false;
        try{ XrayConfig.Options o2=new XrayConfig.Options(); o2.proxyUser="u";
             XrayConfig.build(v,o2); }catch(IllegalArgumentException e){threw=true;}
        check("user-without-pass-rejected", threw);
        // reserved socks port clamped away from engine ports
        XrayConfig.Options o3=new XrayConfig.Options(); o3.socksPort=1819; o3.httpPort=1820;
        XrayConfig.clampOptions(o3);
        check("reserved-ports-clamped", o3.socksPort==10808 && o3.httpPort==10809);
        // custom: verify cert stripped, catch-all direct rejected, local dns replaced
        Profile c=prof("custom","",0);
        c.params.put("rawConfig","{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"certificates\":[{\"usage\":\"verify\",\"certificate\":[\"MIIB\"]}]}}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"dns\":{\"servers\":[\"127.0.0.1\",\"https://dns.example/dns-query\"]},\"routing\":{\"rules\":[{\"type\":\"field\",\"ip\":[\"geoip:ir\"],\"outboundTag\":\"direct\"}]}}");
        String cc=XrayConfig.build(c,new XrayConfig.Options());
        check("custom-verify-cert-stripped", !cc.contains("MIIB"));
        check("custom-local-dns-replaced", !cc.contains("127.0.0.1\",\"https") && cc.contains("1.1.1.1"));
        check("custom-scoped-direct-kept", cc.contains("geoip:ir"));
        Profile c2=prof("custom","",0);
        c2.params.put("rawConfig","{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"ip\":[\"0.0.0.0/0\"],\"outboundTag\":\"direct\"}]}}");
        threw=false;
        try{ XrayConfig.build(c2,new XrayConfig.Options()); }
        catch(IllegalArgumentException e){threw=true;}
        check("custom-catchall-direct-rejected", threw);
        // invalid pin does not count
        Profile hy=prof("hysteria2","example.com",443);
        hy.params.put("insecure","1"); hy.params.put("pinSHA256","x");
        check("invalid-pin-not-ready", !"ready".equals(hy.connectability()));
        check("valid-pin-hex", Profile.validPin("a".repeat(64)));
        check("invalid-pin-x", !Profile.validPin("x"));
        // dns_inside unsafe reason
        Profile ae=prof("aether","example.com",443);
        ae.params.put("dns_inside","0");
        check("dns-inside-unsafe", ae.unsafeReasons().contains("dns-outside-tunnel"));
        // tactics upstream rejected
        Profile ae2=prof("aether","example.com",443);
        ae2.params.put("psiphon_tactics","{\"UpstreamProxy\":\"socks5://x\"}");
        check("tactics-upstream-rejected", "unsupported:psiphon-tactics".equals(ae2.connectability()));
        // api localhost rejected
        Profile ae3=prof("aether","example.com",443);
        ae3.params.put("api_address","127.0.0.1:9999");
        check("api-localhost-rejected", "unsupported:aether-endpoint".equals(ae3.connectability()));
        // ECH false rejected
        Profile ae4=prof("aether","example.com",443);
        ae4.params.put("ech","false");
        check("ech-false-rejected", "unsupported:aether-ech".equals(ae4.connectability()));
        // redact bearer/jwt/private-key/long b64
        String r=Health.redact("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart private-key=abc123 secretKey: xyz "+ "A".repeat(80));
        check("redact-bearer-jwt", !r.contains("eyJ") && !r.contains("abc123") && !r.contains("xyz") && !r.contains("A".repeat(80)));
        // routing truncation counted
        Map<String,Object> rm=new LinkedHashMap<>();
        List<Object> doms=new ArrayList<>();
        for(int i=0;i<250;i++) doms.add("d"+i+".example.com");
        rm.put("domains",doms); rm.put("ports","1".repeat(200));
        Routing.Rule rule=Routing.Rule.fromMap(rm);
        check("rule-truncation-counted", rule.dropped>=51);
        // scan cap on dead network
        AetherEngine.ScanSession ss=new AetherEngine.ScanSession();
        check("scan-no-time-cap", !ss.enoughCandidates(30) && !ss.enoughCandidates(500));
        System.out.println("V226: "+passed+" PASS "+failed+" FAIL");
        if(failed>0) System.exit(1);
    }
}
