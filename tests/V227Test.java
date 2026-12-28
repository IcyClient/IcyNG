package com.ali.icyng;
import java.util.*;
public class V227Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){ if(c){passed++;System.out.println("PASS "+n);}else{failed++;System.out.println("FAIL "+n);} }
    static Profile prof(String proto,String addr,int port){Profile p=new Profile();p.protocol=proto;p.address=addr;p.port=port;p.name=proto;p.id=p.computeId();return p;}
    static Profile custom(String raw){Profile c=prof("custom","",0);c.params.put("rawConfig",raw);return c;}
    static boolean throwsBuild(Profile c){try{XrayConfig.build(c,new XrayConfig.Options());return false;}catch(IllegalArgumentException e){return true;}}
    public static void main(String[] a) throws Exception {
        String base="\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}]";
        // catch-all bypasses
        check("catchall-mixed-scoped", throwsBuild(custom("{"+base+",\"routing\":{\"rules\":[{\"domain\":[\"regexp:.*\",\"geosite:ir\"],\"outboundTag\":\"direct\"}]}}")));
        check("catchall-fullport", throwsBuild(custom("{"+base+",\"routing\":{\"rules\":[{\"port\":\"0-65535\",\"network\":\"tcp,udp\",\"outboundTag\":\"direct\"}]}}")));
        check("catchall-inbound-only", throwsBuild(custom("{"+base+",\"routing\":{\"rules\":[{\"inboundTag\":[\"tun-in\"],\"outboundTag\":\"direct\"}]}}")));
        check("catchall-frag-tag-spoof", throwsBuild(custom("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}},{\"tag\":\"finalMask-direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"ip\":[\"0.0.0.0/0\"],\"outboundTag\":\"finalMask-direct\"}]}}")));
        check("scoped-geoip-kept", !throwsBuild(custom("{"+base+",\"routing\":{\"rules\":[{\"ip\":[\"geoip:ir\"],\"outboundTag\":\"direct\"}]}}")));
        // DNS sanitize forms + inject missing + hosts
        String cc=XrayConfig.build(custom("{"+base+",\"dns\":{\"servers\":[\"https://192.168.1.1/dns-query\",\"tcp://127.0.0.1\",\"localhost:53\",\"[::1]:53\",\"0.0.0.0\",\"https://dns.example/dns-query\"],\"hosts\":{\"x.example\":\"192.168.0.5\",\"y.example\":\"8.8.8.8\"}}}"),new XrayConfig.Options());
        check("dns-local-forms-replaced", !cc.contains("192.168.1.1")&&!cc.contains("tcp://127")&&!cc.contains("localhost:53")&&!cc.contains("[::1]")&&!cc.contains("\"0.0.0.0\"")&&cc.contains("dns.example"));
        check("dns-hosts-local-removed", !cc.contains("192.168.0.5")&&cc.contains("8.8.8.8"));
        String cc2=XrayConfig.build(custom("{"+base+"}"),new XrayConfig.Options());
        check("dns-injected-when-missing", cc2.contains("\"dns\"")&&cc2.contains("1.1.1.1"));
        // policy stats forced
        String cc3=XrayConfig.build(custom("{"+base+",\"policy\":{\"system\":{\"statsOutboundUplink\":false}}}"),new XrayConfig.Options());
        check("policy-stats-forced", cc3.contains("\"statsOutboundUplink\":true")&&cc3.contains("\"statsOutboundDownlink\":true"));
        // iran direct wrong outbound
        String cc4=XrayConfig.build(custom("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}},{\"tag\":\"direct\",\"protocol\":\"blackhole\"}],\"routing\":{\"rules\":[{\"domain\":[\"geosite:category-ir\"],\"outboundTag\":\"block\"},{\"ip\":[\"geoip:ir\"],\"outboundTag\":\"block\"}]}}"),new XrayConfig.Options());
        check("iran-direct-real-freedom", cc4.contains("geoip:ir")&&cc4.split("freedom").length>1);
        // pin emitters
        Profile v=prof("vless","example.com",443);v.credential="11111111-1111-1111-1111-111111111111";
        v.params.put("security","tls");v.params.put("pinSHA256","x");v.params.put("user_allow_insecure","1");
        String vc=XrayConfig.build(v,new XrayConfig.Options());
        check("xray-invalid-pin-dropped-insecure", !vc.contains("pinnedPeerCertSha256")&&vc.contains("\"allowInsecure\":true"));
        Profile v2=prof("vless","example.com",443);v2.credential=v.credential;
        v2.params.put("security","tls");v2.params.put("pinSHA256","a".repeat(64));v2.params.put("user_allow_insecure","1");
        String vc2=XrayConfig.build(v2,new XrayConfig.Options());
        check("xray-valid-pin-no-insecure", vc2.contains("pinnedPeerCertSha256")&&!vc2.contains("allowInsecure"));
        Profile tu=prof("tuic","example.com",443);tu.credential="11111111-1111-1111-1111-111111111111:pass";
        tu.params.put("pinSHA256","x");tu.params.put("user_allow_insecure","1");
        String sb=MiniJson.stringify(SingBoxEngine.outbound(tu,"proxy"));
        check("singbox-invalid-pin-dropped", !sb.contains("certificate_public_key_sha256")&&sb.contains("\"insecure\":true"));
        // security case
        Profile h=prof("http","example.com",443);h.params.put("security","TLS");
        check("http-TLS-uppercase", XrayConfig.build(h,new XrayConfig.Options()).contains("tlsSettings"));
        check("http-TLS-not-plain", !h.unsafeReasons().contains("plain-proxy"));
        // vmess scy none
        Profile vm=prof("vmess","example.com",443);vm.params.put("security","none");vm.params.put("scy","none");
        check("vmess-scy-none-unsafe", vm.unsafeReasons().contains("no-security"));
        Profile vm2=prof("vmess","example.com",443);vm2.params.put("security","none");vm2.params.put("scy","auto");
        check("vmess-scy-auto-ok", !vm2.unsafeReasons().contains("no-security"));
        // dns-in upstream rule before iran direct
        XrayConfig.Options o=new XrayConfig.Options();o.iranBypass=true;o.lanBypass=true;
        String dc=XrayConfig.build(v2,o);
        check("dns-in-rule-present", dc.contains("\"inboundTag\":[\"dns-in\"]"));
        check("dns-in-before-iran", dc.indexOf("dns-in")<dc.indexOf("geoip:ir"));
        // stats custom tag
        long[] st=Health.sumProxyStats("frag,uplink,100;frag,downlink,200;direct,uplink,50;dns-out,uplink,9");
        check("stats-custom-tag", st[0]==100&&st[1]==200&&Health.statsHasProxyTag("mitm,uplink,1"));
        // perApp corrupt + copy dropped
        check("perapp-wrong-shape-corrupt", StoreData.isCorrupt("{\"profiles\":[],\"perApp\":\"allow\"}"));
        check("perapp-packages-wrong-corrupt", StoreData.isCorrupt("{\"profiles\":[],\"perApp\":{\"mode\":\"allow\",\"packages\":\"com.x\"}}"));
        Routing.PerApp pa=new Routing.PerApp();pa.dropped=3;
        check("perapp-copy-dropped", pa.copy().dropped==3);
        // subscription fragment + headers preserve
        Subscription s=new Subscription();s.url="https://example.com/sub#My%20Title";
        check("sub-fragment-title", "My Title".equals(s.displayTitle()));
        Map<String,String> h1=new HashMap<>();h1.put("announce","hello");h1.put("support-url","https://example.com/help");h1.put("device-limit","3");
        s.applyHeaders(h1);s.applyHeaders(new HashMap<>());
        check("sub-headers-preserved", "hello".equals(s.announce)&&s.supportUrl.contains("example.com")&&s.deviceLimit==3);
        // detour broken via json import: dialerProxy to insecure trojan
        String json="{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":443,\"users\":[{\"id\":\"11111111-1111-1111-1111-111111111111\"}]}]},\"streamSettings\":{\"security\":\"tls\",\"sockopt\":{\"dialerProxy\":\"hop\"}}},{\"tag\":\"hop\",\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"hop.example\",\"port\":443,\"password\":\"pw\"}]},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"allowInsecure\":true}}}]}";
        List<Profile> imp=Profile.parseJsonImport(json);
        boolean anyBroken=false;for(Profile p:imp)if("unsupported:detour".equals(p.connectability()))anyBroken=true;
        check("detour-insecure-hop-unsupported", anyBroken);
        // scan ipVersion
        AetherEditor.Fields fld=new AetherEditor.Fields();fld.ipVersion="v4";fld.protocol="wg";
        check("scan-v6-apply-both", AetherEditor.applyScannedEndpoint(fld,"[2001:db8::1]:443",50)&&"both".equals(fld.ipVersion));
        // dynamic contrast
        check("oncolor-pastel-black", Theme.onColorFor(0xFFD0BCFF)==0xFF000000&&Theme.contrast(Theme.onColorFor(0xFFD0BCFF),0xFFD0BCFF)>=4.5);
        check("oncolor-darkblue-white", Theme.onColorFor(0xFF1D4ED8)==0xFFFFFFFF);
        System.out.println("V227: "+passed+" PASS "+failed+" FAIL");
        if(failed>0)System.exit(1);
    }
}
