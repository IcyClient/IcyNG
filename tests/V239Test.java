package com.ali.icyng;
import java.util.*;
public class V239Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    static Map<String,Object> rule(String port,String tag){
        Map<String,Object> r=new LinkedHashMap<>();
        r.put("type","field"); if(port!=null) r.put("port",port);
        r.put("outboundTag",tag); return r;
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
    public static void main(String[] a){
        String uuid="11111111-1111-1111-1111-111111111111";
        // 1 split port union custom
        check("custom-split-ports", customRejected(Arrays.asList(
            rule("1-52,54-32767","direct"), rule("32768-65535","direct")), null));
        check("custom-scoped-ports-ok", !customRejected(Arrays.asList(
            rule("443","direct")), null));
        // balancer CIDR union
        Map<String,Object> bal=new LinkedHashMap<>();
        bal.put("tag","bal"); bal.put("selector",Arrays.asList("direct"));
        Map<String,Object> r1=new LinkedHashMap<>();
        r1.put("ip",Arrays.asList("0.0.0.0/1")); r1.put("balancerTag","bal");
        Map<String,Object> r2=new LinkedHashMap<>();
        r2.put("ip",Arrays.asList("128.0.0.0/1")); r2.put("balancerTag","bal");
        check("custom-balancer-cidr-union", customRejected(
            Arrays.asList(r1,r2), Arrays.asList(bal)));
        // routing rules union
        Routing.Rule d1=new Routing.Rule("a","direct"); d1.ports="1-32767";
        Routing.Rule d2=new Routing.Rule("b","direct"); d2.ports="32768-65535";
        check("routing-split-union", "catch-all-direct".equals(
            Routing.validateAll(Arrays.asList(d1,d2))));
        Routing.Rule d3=new Routing.Rule("c","direct"); d3.ports="443";
        check("routing-scoped-ok", Routing.validateAll(
            Arrays.asList(d3)).isEmpty());
        List<Routing.Rule> union=new ArrayList<>(Arrays.asList(d1,d2,d3));
        check("routing-union-disabled", Routing.disableCatchAllUnion(union)==3
            && !d1.enabled && !d2.enabled);
        // 2 private dns/cdn
        Profile psi=Profile.parse("psiphon://?dns=192.168.1.1#x");
        check("psiphon-private-dns", psi!=null && !psi.isConnectable());
        Profile psi2=Profile.parse("psiphon://?cdnIps=8.8.8.8,127.0.0.1#x");
        check("psiphon-private-cdn", psi2!=null && !psi2.isConnectable());
        Profile ae=Profile.parse("aether://?protocol=masque&psiphon=chain&cdnIps=192.168.1.1#x");
        check("aether-private-cdn", ae!=null && !ae.isConnectable());
        Profile ae2=Profile.parse("aether://?protocol=masque&api-address=192.168.1.1#x");
        check("aether-private-api-address", ae2!=null && !ae2.isConnectable());
        Profile ae3=Profile.parse("aether://?protocol=masque&dns=8.8.8.8#x");
        check("aether-public-dns-ok", ae3==null || ae3.isConnectable()
            || !"unsupported:aether-endpoint".equals(ae3.connectability()));
        // 3 embedded IPv6
        check("ipv6-compatible-private", Routing.isPrivateIp("::192.168.1.1"));
        check("ipv6-translated-private", Routing.isPrivateIp("::ffff:0:192.168.1.1"));
        check("nat64-private", Routing.isPrivateIp("64:ff9b::192.168.1.1"));
        check("nat64-local-private", Routing.isPrivateIp("64:ff9b:1::8.8.8.8"));
        check("6to4-private", Routing.isPrivateIp("2002:c0a8:101::"));
        check("nat64-public-ok", !Routing.isPrivateIp("64:ff9b::8.8.8.8"));
        check("6to4-public-ok", !Routing.isPrivateIp("2002:808:808::"));
        // 6 detour tuic hop under xray main
        Profile main=Profile.parse("vless://"+uuid+"@example.com:443?security=tls#m");
        main.params.put("detour_protocol","tuic");
        main.params.put("detour_address","hop.example");
        main.params.put("detour_port","443");
        main.params.put("detour_credential",uuid);
        main.params.put("detour_param_password","synthetic");
        main.refreshId();
        check("detour-tuic-unsupported", "unsupported:detour".equals(
            main.connectability()));
        // sing-box main xhttp hop
        Profile tuic=Profile.parse("tuic://"+uuid+":synthetic@example.com:443?sni=example.com#t");
        if(tuic!=null){
            tuic.params.put("detour_protocol","vless");
            tuic.params.put("detour_address","hop.example");
            tuic.params.put("detour_port","443");
            tuic.params.put("detour_credential",uuid);
            tuic.params.put("detour_param_type","xhttp");
            tuic.params.put("detour_param_security","tls");
            tuic.refreshId();
            check("detour-xhttp-unsupported", "unsupported:detour".equals(
                tuic.connectability()));
        } else check("detour-xhttp-unsupported", false);
        // pin decorative exception enrolled aether-masque
        String pin="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        Profile am=Profile.parse("aether://example.com:443?protocol=masque&privateKey=syntheticpriv&publicKey=syntheticpub&address=172.16.0.2/32&pinSHA256="+pin+"#x");
        check("aether-masque-pin-applied", am!=null && !am.pinDecorative());
        Profile am2=Profile.parse("aether://?protocol=masque&pinSHA256="+pin+"#x");
        check("aether-pin-decorative", am2!=null && am2.pinDecorative());
        // masque manual pin field visible
        check("masque-pin-field", ManualProfile.visibleFields(
            "masque","","").contains("certFingerprint"));
        // stale rawLink regenerated at decode
        Map<String,Object> m=new LinkedHashMap<>();
        m.put("link","vless://"+uuid+"@old.example:443?security=tls#x");
        m.put("protocol","vless"); m.put("address","new.example");
        m.put("port",443L); m.put("credential",
            "22222222-2222-2222-2222-222222222222");
        Map<String,Object> params=new LinkedHashMap<>();
        params.put("security","tls"); m.put("params",params);
        Profile dec=StoreData.profileFromMap(m);
        check("stale-rawlink-regenerated", dec!=null
            && dec.rawLink.contains("new.example")
            && !dec.rawLink.contains("old.example"));
        // legacy collision ambiguous: selected stays legacy (missing)
        // via decode of two colliding profiles
        Profile pa=Profile.parse("vless://"+uuid+"@example.com:443?security=tls&a=x%7Cb%3Dy#one");
        Profile pb=Profile.parse("vless://"+uuid+"@example.com:443?security=tls&a=x&b=y#two");
        check("legacy-collision-setup", pa!=null && pb!=null
            && pa.computeLegacyId().equals(pb.computeLegacyId())
            && !pa.id.equals(pb.id));
        System.out.println("V239Test: "+passed+" passed, "+failed+" failed");
        if(failed>0) System.exit(1);
    }
}
