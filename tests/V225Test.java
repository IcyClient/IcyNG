package com.ali.icyng;
import java.util.*;
public class V225Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){ if(c){passed++;System.out.println("PASS "+n);}else{failed++;System.out.println("FAIL "+n);} }
    static Profile prof(String proto,String addr,int port){Profile p=new Profile();p.protocol=proto;p.address=addr;p.port=port;p.name=proto+"-"+addr;p.id=p.computeId();return p;}
    public static void main(String[] a) throws Exception {
        // LAN share without credentials: socks-hop path must refuse too.
        boolean threw=false;
        try{ XrayConfig.Options o=new XrayConfig.Options(); o.lanShare=true;
             XrayConfig.buildSocksHop(1819,o); }
        catch(IllegalArgumentException e){ threw=true; }
        check("lan-hop-noauth-rejected", threw);
        // With credentials it builds and LAN inbound is authenticated.
        XrayConfig.Options o2=new XrayConfig.Options(); o2.lanShare=true;
        o2.proxyUser="u"; o2.proxyPass="p";
        String hop=XrayConfig.buildSocksHop(1819,o2);
        check("lan-hop-auth-ok", hop.contains("0.0.0.0"));
        // Duplicate conflicting params gate connectability.
        Profile dup=Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&security=none#x");
        check("dup-param-rejected", dup!=null && "unsupported:duplicate-param".equals(dup.connectability()));
        // type=http not ready-then-throw.
        Profile httpT=prof("vmess","example.com",443);
        httpT.credential="11111111-1111-1111-1111-111111111111";
        httpT.params.put("type","http");
        check("transport-http-unsupported", httpT.connectability().startsWith("unsupported:transport"));
        // splithttp normalized to xhttp and builds.
        Profile split=prof("vless","example.com",443);
        split.credential="11111111-1111-1111-1111-111111111111";
        split.params.put("type","splithttp"); split.params.put("security","tls");
        check("splithttp-ready", "ready".equals(split.connectability()));
        check("splithttp-builds-xhttp",
            XrayConfig.build(split,new XrayConfig.Options()).contains("xhttpSettings"));
        // Reality without pbk rejected.
        Profile real=prof("vless","example.com",443);
        real.credential="11111111-1111-1111-1111-111111111111";
        real.params.put("security","reality");
        check("reality-pbk-required", "unsupported:reality-pbk-required".equals(real.connectability()));
        // KCP seed/header carried.
        Profile kcp=prof("vmess","example.com",443);
        kcp.credential="11111111-1111-1111-1111-111111111111";
        kcp.params.put("type","kcp"); kcp.params.put("seed","seed123");
        kcp.params.put("headerType","srtp");
        String kcfg=XrayConfig.build(kcp,new XrayConfig.Options());
        check("kcp-seed-header", kcfg.contains("seed123") && kcfg.contains("srtp"));
        // WG extra peer emitted.
        Profile wg=prof("wireguard","example.com",51820);
        wg.credential="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        wg.params.put("publicKey","BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=");
        wg.params.put("wg_peer2_publicKey","CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=");
        wg.params.put("wg_peer2_endpoint","peer2.example.com:51820");
        wg.params.put("wg_peer2_allowedIPs","10.9.0.0/24");
        String wcfg=XrayConfig.build(wg,new XrayConfig.Options());
        check("wg-peer2-emitted", wcfg.contains("peer2.example.com:51820")
            && wcfg.contains("10.9.0.0/24"));
        // sing-box detour to wireguard: explicit unsupported, never direct.
        Profile tuic=prof("tuic","example.com",443);
        tuic.credential="11111111-1111-1111-1111-111111111111:pw";
        tuic.params.put("detour_protocol","wireguard");
        tuic.params.put("detour_address","hop.example.com");
        tuic.params.put("detour_port","51820");
        check("singbox-detour-wg-unsupported", "unsupported:detour".equals(tuic.connectability()));
        // Detour ws transport + reality + pin carried.
        Profile hopP=prof("vless","hop.example.com",443);
        hopP.credential="11111111-1111-1111-1111-111111111111";
        hopP.params.put("type","ws"); hopP.params.put("path","/ws");
        hopP.params.put("host","cdn.example.com");
        hopP.params.put("security","reality");
        hopP.params.put("pbk","PUBKEY"); hopP.params.put("sid","abcd");
        hopP.params.put("pinSHA256","a".repeat(64));
        Map<String,Object> det=SingBoxEngine.detourOutbound(hopP,"proxy-detour");
        String detJson=MiniJson.stringify(det);
        check("detour-ws-transport", detJson.contains("\"transport\"") && detJson.contains("/ws"));
        // Hex pinSHA256 is a DER cert pin, not an SPKI pin: it
        // must never be re-encoded as certificate_public_key_sha256
        // (cert/SPKI conflation fix v2.44B).
        check("detour-reality-pin", detJson.contains("PUBKEY") && !detJson.contains("certificate_public_key_sha256"));
        // Aether aliases reach engine args.
        Profile ae=prof("aether","",0);
        ae.params.put("protocol","masque");
        ae.params.put("ipVersion","v4");
        ae.params.put("scanMode","thorough");
        String args=String.join(" ",AetherEngine.buildArgs(ae,"/n","/s"));
        check("aether-alias-ip", args.contains("--ip v4"));
        check("aether-alias-scan-normal-none", !args.contains("--scan"));
        ae.manualScan=true;
        check("aether-alias-scan-manual", String.join(" ",AetherEngine.buildArgs(ae,"/n","/s")).contains("--scan thorough"));
        Profile aeDash=prof("aether","",0);
        aeDash.params.put("ipVersion","-evil");
        check("aether-alias-dash-rejected", "unsupported:aether-param".equals(aeDash.connectability()));
        // Free merge round-robin: second source not starved by cap.
        List<Profile> fresh=new ArrayList<>();
        for(int i=0;i<500;i++){ Profile p=prof("vless","a"+i+".example.com",443);
            p.credential="11111111-1111-1111-1111-111111111111";
            p.subscription="srcA"; p.id=p.computeId(); fresh.add(p); }
        for(int i=0;i<10;i++){ Profile p=prof("vless","b"+i+".example.com",443);
            p.credential="22222222-2222-2222-2222-222222222222";
            p.subscription="srcB"; p.id=p.computeId(); fresh.add(p); }
        List<Profile> merged=FreeConfigs.mergeCache(new ArrayList<>(),fresh);
        long bCount=merged.stream().filter(p->"srcB".equals(p.subscription)).count();
        check("free-merge-roundrobin", merged.size()==500 && bCount==10);
        // Backup section presence flags.
        StoreData.Data only=StoreData.decode(
            "{\"version\":2,\"profiles\":[],\"settings\":{\"theme\":\"s:blue\"}}");
        check("backup-presence-absent", !only.hasRules && !only.hasPerApp && !only.hasFree);
        StoreData.Data full=StoreData.decode(StoreData.encode(new StoreData.Data()));
        check("backup-presence-full", full.hasRules && full.hasPerApp && full.hasFree);
        System.out.println("V225: "+passed+" passed, "+failed+" failed");
        if(failed>0) System.exit(1);
    }
}
