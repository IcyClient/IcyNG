package com.ali.icyng;
import java.util.*;
public class V243Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    static Map<String,Object> rule(Object... kv){
        Map<String,Object> r=new LinkedHashMap<>();
        r.put("type","field");
        for(int i=0;i+1<kv.length;i+=2) r.put((String)kv[i],kv[i+1]);
        return r;
    }
    static boolean customRejected(List<Object> rules, String tunV4){
        Map<String,Object> cfg=new LinkedHashMap<>();
        List<Object> obs=new ArrayList<>();
        Map<String,Object> proxy=new LinkedHashMap<>();
        proxy.put("protocol","vless"); proxy.put("tag","proxy"); obs.add(proxy);
        Map<String,Object> direct=new LinkedHashMap<>();
        direct.put("protocol","freedom"); direct.put("tag","direct"); obs.add(direct);
        cfg.put("outbounds",obs);
        Map<String,Object> routing=new LinkedHashMap<>();
        routing.put("rules",rules);
        cfg.put("routing",routing);
        XrayConfig.Options o=new XrayConfig.Options();
        o.tunAddrV4=tunV4;
        try { XrayConfig.rejectCatchAllDirect(cfg,o); return false; }
        catch (IllegalArgumentException e) { return true; }
    }
    static List<Object> rules(Map<String,Object>... rs){
        return new ArrayList<>(Arrays.asList(rs));
    }
    public static void main(String[] a) throws Exception {
        // Custom TUN address wiring (v2.43): source guard judges
        // against the user-changed vpnIfaceAddr, not only default.
        check("custom-tun-source-single", customRejected(rules(
            rule("source",Arrays.asList("10.7.0.1"),
                "outboundTag","direct")), "10.7.0.1"));
        check("custom-tun-source-subnet", customRejected(rules(
            rule("source",Arrays.asList("10.7.0.0/30"),
                "outboundTag","direct")), "10.7.0.1"));
        check("custom-tun-split-ports", customRejected(rules(
            rule("port","1-52,54-32767","source",
                Arrays.asList("10.7.0.1"),"outboundTag","direct"),
            rule("port","32768-65535","source",
                Arrays.asList("10.7.0.1"),"outboundTag","direct")),
            "10.7.0.1"));
        check("custom-tun-localip", customRejected(rules(
            rule("localIP",Arrays.asList("10.7.0.1"),
                "outboundTag","direct")), "10.7.0.1"));
        // Same source is scoped when TUN is elsewhere (LAN-like).
        check("custom-tun-source-scoped-elsewhere", !customRejected(rules(
            rule("port","443","source",Arrays.asList("10.7.0.1"),
                "outboundTag","direct")), "172.19.0.1"));
        check("custom-tun-default-still-guarded", customRejected(rules(
            rule("source",Arrays.asList("172.19.0.1"),
                "outboundTag","direct")), "172.19.0.1"));
        // clampOptions sanitizes tunAddrV4.
        XrayConfig.Options bad=new XrayConfig.Options();
        bad.tunAddrV4="not-an-ip";
        check("clamp-tun-addr", "172.19.0.1".equals(
            XrayConfig.clampOptions(bad).tunAddrV4));
        XrayConfig.Options good=new XrayConfig.Options();
        good.tunAddrV4=" 10.7.0.1 ";
        check("clamp-tun-addr-keep", "10.7.0.1".equals(
            XrayConfig.clampOptions(good).tunAddrV4));
        check("shallow-copy-tun", "10.7.0.1".equals(
            XrayConfig.shallowCopy(good).tunAddrV4));

        // validateAll union blocked also for custom profiles.
        Profile custom=new Profile();
        custom.protocol="custom"; custom.name="c";
        custom.params.put("rawConfig",
            "{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\"}]}");
        XrayConfig.Options o=new XrayConfig.Options();
        Routing.Rule h1=new Routing.Rule("h1",Routing.ACTION_DIRECT);
        h1.ips.add("0.0.0.0/1"); h1.network="tcp,udp";
        Routing.Rule h2=new Routing.Rule("h2",Routing.ACTION_DIRECT);
        h2.ips.add("128.0.0.0/1"); h2.network="tcp,udp";
        o.customRules=Arrays.asList(h1,h2);
        boolean rejected=false;
        try { XrayConfig.build(custom,o); }
        catch (IllegalArgumentException e) { rejected=true; }
        check("validateall-custom-profile", rejected);

        // MITM cert info: fingerprint/validity from generated cert.
        CertGen.Generated g=CertGen.generate("IcyNG Personal CA");
        CertGen.Info info=CertGen.info(g.certPem);
        check("cert-info-fingerprint", info.fingerprint.length()==95
            && info.fingerprint.contains(":"));
        check("cert-info-validity", info.validNow
            && info.notAfterMs>info.notBeforeMs);
        check("cert-info-der", info.der.length>200);
        check("cert-info-garbage", CertGen.info("junk").fingerprint.isEmpty());
        CertGen.Generated g2=CertGen.generate("IcyNG Personal CA");
        check("cert-info-regen-differs", !info.fingerprint.equals(
            CertGen.info(g2.certPem).fingerprint));

        // Subscription edit: stable id, HTTPS only, name kept.
        Subscription sub=new Subscription("https://example.com/sub");
        String id=sub.id;
        check("sub-edit-ok", sub.editNameAndUrl("My Sub",
            "https://example.com/other").isEmpty()
            && sub.id.equals(id) && "My Sub".equals(sub.displayTitle())
            && sub.url.endsWith("/other"));
        check("sub-edit-http-rejected", !sub.editNameAndUrl("X",
            "http://example.com/sub").isEmpty()
            && sub.url.endsWith("/other"));
        check("sub-edit-invalid-rejected", !sub.editNameAndUrl("X",
            "not a url").isEmpty());

        // Endpoint log marks from the real engine binary.
        check("ep-wg-selected", "162.159.192.1:2408".equals(
            AetherEngine.parseEndpointLog(
                "[+] selected WireGuard endpoint 162.159.192.1:2408")));
        check("ep-masque-selected", "[2606:4700:d0::1]:443".equals(
            AetherEngine.parseEndpointLog(
                "[+] selected MASQUE gateway [2606:4700:d0::1]:443")));
        check("ep-best-gateway", "162.159.193.2:8443".equals(
            AetherEngine.parseEndpointLog(
                "[+] best gateway 162.159.193.2:8443 (12 ms)")));
        check("ep-candidate-ok", "162.159.192.9:2408".equals(
            AetherEngine.parseEndpointLog(
                "[+] candidate ok 162.159.192.9:2408")));
        check("ep-cached-rejected", AetherEngine.parseEndpointLog(
            "[+] cached endpoint 162.159.192.1:2408").isEmpty());
        check("ep-none-rejected", AetherEngine.parseEndpointLog(
            "[-] no usable WireGuard endpoint found: x").isEmpty());

        // Edited subscription survives encode/decode: stable id,
        // user title and edit fields kept (v2.43).
        StoreData.Data d=new StoreData.Data();
        d.subscriptions.add(sub);
        StoreData.Data back=StoreData.decode(StoreData.encode(d));
        check("sub-roundtrip-stable-id", back.subscriptions.size()==1
            && back.subscriptions.get(0).id.equals(id)
            && "My Sub".equals(back.subscriptions.get(0).displayTitle())
            && back.subscriptions.get(0).url.endsWith("/other"));

        System.out.println("V243Test: "+passed+" PASS, "+failed+" FAIL");
        if(failed>0) System.exit(1);
    }
}
