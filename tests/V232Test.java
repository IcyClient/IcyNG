package com.ali.icyng;
import java.util.*;
public class V232Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    static Profile custom(String raw){
        Profile p=new Profile();p.protocol="custom";p.address="";p.port=0;p.name="c";
        p.params.put("rawConfig",raw);p.id=p.computeId();return p;
    }
    public static void main(String[] a){
        // SSRF expanded IPv6 + 0/8
        check("ssrf-expanded-loopback", !Subscription.validateUrl("https://[0:0:0:0:0:0:0:1]/sub").isEmpty());
        check("ssrf-expanded-mapped", !Subscription.validateUrl("https://[0:0:0:0:0:ffff:7f00:0001]/sub").isEmpty());
        check("ssrf-zero8", !Subscription.validateUrl("https://0.0.0.1/sub").isEmpty());
        check("ssrf-public-ok", Subscription.validateUrl("https://example.com/sub").isEmpty());
        check("private-expanded-ula", Routing.isPrivateIp("fd00:0:0:0:0:0:0:1"));
        check("private-public-v6", !Routing.isPrivateIp("2606:4700:4700:0:0:0:0:1111"));
        // routing validate + widening
        Routing.Rule r=new Routing.Rule();r.action="proxy";r.ips.add("10.0.0.0/33");
        check("rule-bad-prefix", !Routing.validate(r).isEmpty());
        Routing.Rule r2=new Routing.Rule();r2.action="proxy";r2.ips.add("1ffff::/64");
        check("rule-bad-v6group", !Routing.validate(r2).isEmpty());
        Map<String,Object> m=new LinkedHashMap<>();
        m.put("action","blok");m.put("domains",Arrays.asList("example.com"));m.put("enabled",true);
        check("rule-typo-action-disabled", !Routing.Rule.fromMap(m).enabled);
        Map<String,Object> m2=new LinkedHashMap<>();
        m2.put("action","direct");m2.put("domains",Arrays.asList("example.com"));
        char[] big=new char[200];Arrays.fill(big,'1');
        m2.put("ports",new String(big));m2.put("enabled",true);
        check("rule-oversized-ports-disabled", !Routing.Rule.fromMap(m2).enabled);
        Map<String,Object> m3=new LinkedHashMap<>();
        m3.put("action","direct");m3.put("domains",Arrays.asList("example.com"));m3.put("network","sctp");m3.put("enabled",true);
        check("rule-bad-network-disabled", !Routing.Rule.fromMap(m3).enabled);
        // redact
        String red=Health.redact("Authorization: Basic dXNlcjpwYXNz Cookie: session=abc123 psiphon://secret@host");
        check("redact-basic", !red.contains("dXNlcjpwYXNz"));
        check("redact-cookie", !red.contains("abc123"));
        check("redact-psiphon", !red.contains("secret@host"));
        // custom DNS tag + upstream first
        String obs="\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"example.com\",\"port\":443,\"id\":\"11111111-1111-1111-1111-111111111111\",\"encryption\":\"none\"}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}]";
        String out=XrayConfig.build(custom("{"+obs+",\"dns\":{\"tag\":\"my-dns\",\"servers\":[\"1.1.1.1\"]},\"routing\":{\"rules\":[{\"type\":\"field\",\"inboundTag\":[\"dns-in\"],\"domain\":[\"domain:ir\"],\"outboundTag\":\"direct\"}]}}"),new XrayConfig.Options());
        check("dns-tag-normalized", out.contains("\"tag\":\"dns-in\"") && !out.contains("my-dns"));
        check("dns-upstream-first", out.indexOf("\"inboundTag\":[\"dns-in\"]")>=0
            && out.indexOf("\"outboundTag\":\"proxy\"")>out.indexOf("\"inboundTag\":[\"dns-in\"]")
            && out.indexOf("\"outboundTag\":\"proxy\"")<out.indexOf("domain:ir"));
        // remoteDNS host:port rejected (WG)
        Profile wg=new Profile();wg.protocol="wireguard";wg.address="example.com";wg.port=51820;wg.name="wg";
        wg.credential="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        wg.params.put("publicKey","AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        wg.params.put("address","10.0.0.2/32");wg.params.put("dns","dns.example.com:53,1.1.1.1");
        String wgOut=XrayConfig.build(wg,new XrayConfig.Options());
        check("remotedns-hostport-rejected", !wgOut.contains("dns.example.com") && wgOut.contains("1.1.1.1"));
        // detour missing tag broken
        List<Profile> imp=Profile.parseJsonImport("{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"a\",\"server\":\"example.com\",\"server_port\":443,\"uuid\":\"11111111-1111-1111-1111-111111111111\",\"detour\":\"missing\"}]}");
        check("detour-missing-broken", imp.size()==1 && !imp.get(0).param("detour_broken").isEmpty());
        // freeAlsoIn identity stable
        Profile p=Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443#x");
        String id1=p.id;p.params.put("freeAlsoIn","Src");
        check("freealsoin-id-stable", p.computeId().equals(id1));
        // invalid explicit ports
        check("http-bad-port", Profile.parse("http://user:pass@example.com:abc") == null);
        check("http-zero-port", Profile.parse("http://user:pass@example.com:0") == null);
        check("socks-bad-port", Profile.parse("socks://example.com:99999") == null);
        check("masque-bad-port", Profile.parse("masque://example.com:99999") == null);
        check("http-default-port", Profile.parse("httpproxy://example.com") != null);
        // vmess legacy overflow port
        String legacy="{\"add\":\"example.com\",\"port\":4294967739,\"id\":\"11111111-1111-1111-1111-111111111111\",\"ps\":\"x\"}";
        String b64=Base64.getEncoder().encodeToString(legacy.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        check("vmess-overflow-port", Profile.parse("vmess://"+b64)==null);
        // subFromMap sanitize
        Map<String,Object> sm=new LinkedHashMap<>();
        sm.put("url","https://example.com/sub");
        sm.put("title","ok\u202Eevil");sm.put("supportUrl","https://127.0.0.1/x");
        Subscription s=StoreData.subFromMap(sm);
        check("sub-title-sanitized", !s.title.contains("\u202E"));
        check("sub-support-private-rejected", s.supportUrl.isEmpty());
        System.out.println("V232: "+passed+" PASS, "+failed+" FAIL");
        if(failed>0) System.exit(1);
    }
}
