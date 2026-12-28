package com.ali.icyng;
import java.util.*;
public class V229Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){ if(c){passed++;System.out.println("PASS "+n);}else{failed++;System.out.println("FAIL "+n);} }
    static Profile prof(String proto,String addr,int port){Profile p=new Profile();p.protocol=proto;p.address=addr;p.port=port;p.name=proto;p.id=p.computeId();return p;}
    static Profile custom(String raw){Profile c=prof("custom","",0);c.params.put("rawConfig",raw);return c;}
    static boolean throwsBuild(Profile c){try{XrayConfig.build(c,new XrayConfig.Options());return false;}catch(IllegalArgumentException e){return true;}}
    public static void main(String[] a) throws Exception {
        String base="\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}]";
        check("dns-port-spaces-rejected", throwsBuild(custom("{"+base+",\"routing\":{\"rules\":[{\"port\":\"443, 53\",\"outboundTag\":\"direct\"}]}}")));
        check("dns-port-range-rejected", throwsBuild(custom("{"+base+",\"routing\":{\"rules\":[{\"port\":\"50-60\",\"outboundTag\":\"direct\"}]}}")));
        check("dns-port-5353-kept", !throwsBuild(custom("{"+base+",\"routing\":{\"rules\":[{\"domain\":[\"geosite:ir\"],\"port\":\"5353\",\"outboundTag\":\"direct\"}]}}")));
        check("empty-dialmode-freedom-rejected", throwsBuild(custom("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\",\"streamSettings\":{\"sockopt\":{\"dialMode\":\"\"}}}]}")));
        check("real-dialmode-kept", !throwsBuild(custom("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\",\"streamSettings\":{\"sockopt\":{\"dialMode\":\"oob.1\"}}}]}")));
        check("split-cidr-rejected", throwsBuild(custom("{"+base+",\"routing\":{\"rules\":[{\"ip\":[\"0.0.0.0/1\",\"128.0.0.0/1\"],\"outboundTag\":\"direct\"}]}}")));
        check("regexp-global-rejected", throwsBuild(custom("{"+base+",\"routing\":{\"rules\":[{\"domain\":[\"regexp:^.*$\"],\"outboundTag\":\"direct\"}]}}")));
        // invalid pin keeps consent
        Profile c=custom("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{},\"streamSettings\":{\"tlsSettings\":{\"allowInsecure\":true,\"pinnedPeerCertSha256\":\"x\"}}}]}");
        c.params.put("user_allow_insecure","1");
        check("invalid-pin-keeps-consent", XrayConfig.build(c,new XrayConfig.Options()).contains("allowInsecure"));
        // string port no duplicate socks
        String sp=XrayConfig.build(custom("{"+base+",\"inbounds\":[{\"tag\":\"mixed-in\",\"protocol\":\"mixed\",\"port\":\"10808\"}]}"),new XrayConfig.Options());
        check("string-port-no-dup-socks", sp.contains("mixed-in")&&!sp.contains("\"socks-in\""));
        // inboundTag string extended
        String it=XrayConfig.build(custom("{"+base+",\"routing\":{\"rules\":[{\"inboundTag\":\"mixed-in\",\"domain\":[\"geosite:ir\"],\"outboundTag\":\"direct\"}]}}"),new XrayConfig.Options());
        check("inboundtag-string-extended", it.contains("tun-in")&&it.contains("socks-in"));
        // empty dns servers injected
        String dns=XrayConfig.build(custom("{"+base+",\"dns\":{\"servers\":[]}}"),new XrayConfig.Options());
        check("empty-dns-injected", dns.contains("\"dns\"")&&!dns.contains("\"servers\":[]"));
        // probe consent explicit (pinned main, insecure chain)
        Profile main=prof("vless","example.com",443);main.credential="11111111-1111-1111-1111-111111111111";
        main.params.put("security","tls");main.params.put("pinSHA256","a".repeat(64));
        Profile chain=prof("trojan","hop.example",443);chain.credential="pass";
        chain.params.put("security","tls");chain.params.put("allowInsecure","1");
        XrayConfig.Options o=new XrayConfig.Options();o.chainProfile=chain;
        String probe=XrayConfig.buildProbe(main,o,true);
        check("probe-chain-consent-explicit", probe.contains("allowInsecure"));
        String probe2=XrayConfig.buildProbe(main,o,false);
        check("probe-chain-no-consent", !probe2.contains("allowInsecure"));
        // Aether psiphon-only ip, fragment h3, endpoint
        Profile psi=prof("psiphon","",0);psi.params.put("ipVersion","v6");psi.params.put("dns","1.1.1.1");
        List<String> args=AetherEngine.buildArgs(psi,"/tmp/lib","/tmp/state");
        check("psiphon-only-ip", args.contains("--ip")&&args.contains("v6"));
        check("psiphon-only-dns", args.contains("--dns"));
        Profile ae=prof("aether","example.com",443);ae.params.put("protocol","masque");ae.params.put("httpVersion","h3");ae.params.put("fragment","1");
        List<String> aa=AetherEngine.buildArgs(ae,"/tmp/lib","/tmp/state");
        check("fragment-never-h3", aa.contains("--h3")&&!aa.contains("--fragment"));
        check("endpoint-oversized-port-rejected", AetherEngine.parseEndpointLog("selected MASQUE gateway 1.2.3.4:123456").isEmpty());
        check("endpoint-ok", AetherEngine.parseEndpointLog("selected MASQUE gateway 1.2.3.4:8443").equals("1.2.3.4:8443"));
        check("endpoint-ipv6-zone", AetherEngine.parseEndpointLog("selected MASQUE gateway [fe80::1%eth0]:8443").contains("8443"));
        // Health stats + url
        long[] st=Health.sumProxyStats("proxy,downlink,10;api,downlink,100;dns,downlink,50;proxy,uplink,5");
        check("stats-ignores-api-dns", st[1]==10&&st[0]==5);
        check("realdelay-userinfo-rejected", Health.realDelayUrl("https://example.com@evil.example/x").equals(Health.REAL_DELAY_URL_DEFAULT));
        // Subscription
        Subscription sub=new Subscription();sub.totalBytes=Long.MAX_VALUE/2;sub.uploadBytes=Long.MAX_VALUE/4;sub.downloadBytes=0;
        check("quota-no-overflow", sub.quotaPercent()==50);
        sub.expireAtSec=1000;
        check("daysleft-expired-negative", sub.daysLeft(1001)<0&&!sub.isExpiringSoon(1001));
        // merge manual preserved
        Subscription ms=new Subscription();ms.url="https://example.com/sub";ms.id=Subscription.idForUrl(ms.url);
        Profile old=prof("vless","a.example",443);old.credential="11111111-1111-1111-1111-111111111111";old.manual=true;old.subscriptionId=ms.id;old.subscription=ms.url;old.id=old.computeId();
        Profile fresh=old.copy();fresh.manual=false;
        Subscription.MergeResult mr=Subscription.merge(Arrays.asList(old),ms,Arrays.asList(fresh),"");
        check("merge-keeps-manual", mr.profiles.size()==1&&mr.profiles.get(0).manual);
        // Free
        check("free-csv-trim", FreeConfigs.enabledSources("patterniha, barryfar").size()==2);
        check("free-unknown-label", FreeConfigs.sourceNameForLabel("free:unknownX").equals("free:unknownX"));
        // BOM import
        check("import-bom-link", Profile.parseImport("\uFEFFvless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#x").size()==1);
        check("import-bom-json", Profile.parseJsonImportReport("\uFEFF{\"outbounds\":[{\"type\":\"vless\",\"server\":\"example.com\",\"server_port\":443,\"uuid\":\"11111111-1111-1111-1111-111111111111\"}]}").profiles.size()==1);
        // StoreData dropped non-map
        StoreData.Data d=StoreData.decode("{\"version\":2,\"profiles\":[123],\"freeProfiles\":[\"x\"]}");
        check("storedata-nonmap-dropped", d.droppedRecords>=2);
        check("storedata-nonmap-corrupt", StoreData.isCorrupt("{\"version\":2,\"profiles\":[123]}"));
        // Theme light contrast
        boolean ok=true;
        for(String id:Theme.IDS){Theme.Palette pal=Theme.palette(id,false);
            if(Theme.contrast(pal.teal,pal.surface2)<4.5)ok=false;
            if(Theme.contrast(pal.primaryLight,pal.surface2)<4.5)ok=false;}
        check("theme-light-contrast", ok);
        // Backup password codepoints: 5 emoji = 5 codepoints <10 must fail; 10 emoji ok length-wise (encrypt succeeds)
        boolean threw=false;try{Backup.encrypt("😀😀😀😀😀","x",0);}catch(IllegalArgumentException e){threw=true;}
        check("backup-emoji-short-rejected", threw);
        check("backup-emoji-10-ok", Backup.encrypt("😀".repeat(10),"hello",0).length()>10);
        // QR inverted
        try{
            com.google.zxing.qrcode.QRCodeWriter w=new com.google.zxing.qrcode.QRCodeWriter();
            com.google.zxing.common.BitMatrix m=w.encode("vless://test",com.google.zxing.BarcodeFormat.QR_CODE,200,200);
            int[] px=new int[200*200];
            for(int y=0;y<200;y++)for(int x=0;x<200;x++)px[y*200+x]=m.get(x,y)?0xFFFFFFFF:0xFF000000;
            check("qr-inverted-decodes", QrDecode.decodePixels(px,200,200).equals("vless://test"));
        }catch(Exception e){check("qr-inverted-decodes",false);}
        System.out.println("V229: "+passed+" PASS "+failed+" FAIL");
        if(failed>0)System.exit(1);
    }
}
