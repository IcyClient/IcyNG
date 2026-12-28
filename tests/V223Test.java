package com.ali.icyng;
import java.util.*;
public class V223Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){ if(c){passed++;System.out.println("PASS "+n);}else{failed++;System.out.println("FAIL "+n);} }
    static Profile prof(String proto,String addr,int port){Profile p=new Profile();p.protocol=proto;p.address=addr;p.port=port;p.name=proto+"-"+addr;p.id=p.computeId();return p;}
    public static void main(String[] a) throws Exception {
        // Proxy-only MITM/Serverless must probe; TUN MITM need not.
        check("probe-proxyonly-mitm", Health.probeRequired(false,true));
        check("probe-tun-mitm-not-required", !Health.probeRequired(false,false));
        check("probe-normal", Health.probeRequired(true,false));
        check("connected-needs-probe", !Health.canClaimConnected(true,false,true,false)
            && Health.canClaimConnected(true,false,true,true));
        // Ping sort: real group before TCP group, never interleaved.
        Profile tcpFast=prof("vless","a.example",443); tcpFast.tcpPingMs=10; tcpFast.lastPingKind="tcp";
        Profile realSlow=prof("vless","b.example",443); realSlow.pingMs=900; realSlow.lastPingKind="real";
        Profile realFast=prof("vless","c.example",443); realFast.pingMs=50; realFast.lastPingKind="real";
        Profile none=prof("vless","d.example",443);
        List<Profile> sorted=Organize.sortProfiles(Arrays.asList(tcpFast,none,realSlow,realFast),"ping");
        check("sort-real-before-tcp", sorted.get(0)==realFast && sorted.get(1)==realSlow
            && sorted.get(2)==tcpFast && sorted.get(3)==none);
        // geoip rule carries per-rule domainStrategy.
        Routing.Rule ip=new Routing.Rule("x",Routing.ACTION_DIRECT); ip.ips.add("geoip:ir");
        check("geoip-rule-domainstrategy", XrayConfig.ruleJson(ip,false).contains("\"domainStrategy\":\"IPIfNonMatch\""));
        // Normal config Iran rules present.
        XrayConfig.Options o=new XrayConfig.Options(); o.iranBypass=true;
        String cfg=XrayConfig.build(prof("vless","example.com",443),o,false);
        check("iran-rules-normal", cfg.contains("geosite:category-ir") && cfg.contains("geoip:ir"));
        // Custom config gets Iran direct injected + direct outbound.
        Profile custom=prof("custom","",0);
        custom.params.put("customKind","serverless");
        custom.params.put("rawConfig","{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\",\"streamSettings\":{\"finalMask\":{\"tcp\":[{\"type\":\"fragment\"}]}}}],\"routing\":{\"rules\":[{\"type\":\"field\",\"outboundTag\":\"proxy\"}]}}");
        String cc=XrayConfig.build(custom,o,false);
        check("iran-rules-custom", cc.contains("geosite:category-ir") && cc.contains("geoip:ir")
            && cc.contains("\"tag\":\"direct\""));
        // Idempotent: second build from injected config does not duplicate.
        Profile custom2=prof("custom","",0);
        custom2.params.put("customKind","serverless");
        custom2.params.put("rawConfig",cc);
        String cc2=XrayConfig.build(custom2,o,false);
        check("iran-rules-custom-idempotent",
            cc2.split("geoip:ir",-1).length-1==1);
        // CertGen NameConstraints permitted DNS only.
        CertGen.Generated g=CertGen.generate("IcyNG Personal CA");
        String b64=g.certPem.replaceAll("-----[^-]+-----","").replaceAll("\\s","");
        java.security.cert.X509Certificate cert=(java.security.cert.X509Certificate)
            java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCertificate(new java.io.ByteArrayInputStream(
                java.util.Base64.getDecoder().decode(b64)));
        check("cert-nameconstraints",
            cert.getExtensionValue("2.5.29.30")!=null
            && cert.getCriticalExtensionOIDs()!=null
            && cert.getCriticalExtensionOIDs().contains("2.5.29.30")
            && cert.getBasicConstraints()==0);
        System.out.println("V223: "+passed+" passed, "+failed+" failed");
        if(failed>0) System.exit(1);
    }
}
