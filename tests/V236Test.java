package com.ali.icyng;
import java.util.*;
public class V236Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    static String pin(){ StringBuilder s=new StringBuilder();
        for(int i=0;i<64;i++) s.append('a'); return s.toString(); }
    public static void main(String[] a){
        // Decorative pin: Reality / Aether / Psiphon
        Profile r=Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&sni=example.com&pcs="+pin()+"&insecure=1#r");
        check("reality-pin-decorative", r!=null && r.pinDecorative()
            && "unsupported:pin-unsupported".equals(r.connectability())
            && r.unsafeReasons().contains("insecure-flag"));
        Profile ae=Profile.parse("aether://x?protocol=wg&pcs="+pin()+"&insecure=1#ae");
        check("aether-pin-decorative", ae==null || ae.pinDecorative());
        if(ae!=null) check("aether-pin-unsupported",
            "unsupported:pin-unsupported".equals(ae.connectability()));
        Profile ps=Profile.parse("psiphon://x?pcs="+pin()+"&insecure=1#ps");
        check("psiphon-pin-decorative", ps==null || ps.pinDecorative());
        // Real TLS pin still ready
        Profile t=Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&sni=example.com&pcs="+pin()+"&insecure=1#t");
        check("tls-pin-still-ready", t!=null && !t.pinDecorative()
            && "ready".equals(t.connectability()));
        // Oversized param rejected at import (decode cap alignment)
        StringBuilder big=new StringBuilder();
        for(int i=0;i<70000;i++) big.append('x');
        Profile bp=Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&ech="+big+"#b");
        check("oversized-param-rejected", bp==null);
        // parseMany token cap: valid link after 10000 junk tokens not scanned
        StringBuilder many=new StringBuilder();
        for(int i=0;i<10050;i++) many.append("x ");
        many.append("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#late");
        check("parseMany-token-cap", Profile.parseMany(many.toString()).isEmpty());
        StringBuilder few=new StringBuilder();
        for(int i=0;i<10;i++) few.append("x ");
        few.append("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#ok");
        check("parseMany-normal", Profile.parseMany(few.toString()).size()==1);
        // JSON rejectedTypes cap
        StringBuilder js=new StringBuilder("{\"outbounds\":[");
        for(int i=0;i<500;i++){ if(i>0)js.append(',');
            js.append("{\"type\":\"direct\",\"tag\":\"d").append(i).append("\"}"); }
        js.append("]}");
        Profile.ImportReport rep=Profile.parseJsonImportReport(js.toString());
        check("rejected-types-capped", rep.rejectedDangerous==500
            && rep.rejectedTypes.size()<=100);
        // Oversized rawConfig full config rejected
        StringBuilder raw=new StringBuilder("{\"inbounds\":[],\"outbounds\":[],\"remarks\":\"big\",\"pad\":\"");
        for(int i=0;i<1100000;i++) raw.append('y');
        raw.append("\"}");
        Profile.ImportReport rep2=Profile.parseJsonImportReport(raw.toString());
        check("oversized-rawconfig-rejected", rep2.profiles.isEmpty()
            && rep2.rejectedInvalid>=1);
        // VMess manual edit preserves reality/headerType/extra fields
        Profile vm=Profile.parse("vmess://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&type=grpc&serviceName=svc&headerType=http&decoySni=decoy.example&mode=gun&sni=example.com#vm");
        check("vmess-parse", vm!=null);
        if(vm!=null){
            ManualProfile.Fields f=ManualProfile.fromProfile(vm);
            f.name="renamed";
            Profile edited=ManualProfile.toEditedProfile(f);
            check("vmess-edit-preserves", edited!=null
                && "reality".equals(edited.param("security"))
                && "http".equals(edited.param("headerType"))
                && "svc".equals(edited.param("serviceName"))
                && "decoy.example".equals(edited.param("decoySni"))
                && "gun".equals(edited.param("mode"))
                && !edited.param("pbk").isEmpty()
                && "abcd".equals(edited.param("sid")));
        }
        // Synthesize does not leak detour credential
        Profile d=Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#d");
        d.rawLink=""; d.params.put("detour_protocol","trojan");
        d.params.put("detour_address","hop.example");
        d.params.put("detour_credential","hopsecret");
        String syn=d.toLink();
        check("synthesize-no-detour-leak", !syn.contains("hopsecret")
            && !syn.contains("detour"));
        // Custom exit fails closed in buildSocksHop
        Profile custom=new Profile(); custom.protocol="custom";
        custom.name="c"; custom.params.put("rawConfig","{}");
        boolean threw=false;
        try{ XrayConfig.buildSocksHop(1819,new XrayConfig.Options(),null,custom); }
        catch(IllegalArgumentException e){ threw=true; }
        check("custom-exit-rejected", threw);
        // Pool member with own detour excluded
        XrayConfig.Options o=new XrayConfig.Options();
        o.balancerStrategy="leastPing";
        Profile main=Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#main");
        Profile member=Profile.parse("vless://22222222-2222-2222-2222-222222222222@example.com:8443?security=tls#m");
        member.params.put("detour_protocol","trojan");
        member.params.put("detour_address","hop.example");
        member.params.put("detour_port","443");
        member.params.put("detour_credential","s");
        member.refreshId();
        Profile member2=Profile.parse("vless://33333333-3333-3333-3333-333333333333@example.com:9443?security=tls#m2");
        o.pool=new ArrayList<>(Arrays.asList(main,member,member2));
        List<Profile> pool=XrayConfig.effectivePool(main,o);
        check("pool-detour-member-excluded", !pool.contains(member)
            && pool.contains(member2));
        // Custom direct rule scoped to tun-in
        XrayConfig.Options o2=new XrayConfig.Options();
        o2.lanShare=true; o2.proxyUser="u"; o2.proxyPass="p";
        Routing.Rule rule=new Routing.Rule("r1",Routing.ACTION_DIRECT);
        rule.domains.add("example.org"); rule.enabled=true;
        o2.customRules=new ArrayList<>(Arrays.asList(rule));
        String cfg=XrayConfig.build(main,o2);
        check("custom-direct-tun-scoped",
            cfg.contains("\"inboundTag\":[\"tun-in\"],\"domain\":[\"domain:example.org\"]"));
        System.out.println("RESULT passed="+passed+" failed="+failed);
        if(failed>0) System.exit(1);
    }
}
