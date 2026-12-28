package com.ali.icyng;
import java.util.*;
public class V224Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){ if(c){passed++;System.out.println("PASS "+n);}else{failed++;System.out.println("FAIL "+n);} }
    static Profile prof(String proto,String addr,int port){Profile p=new Profile();p.protocol=proto;p.address=addr;p.port=port;p.name=proto+"-"+addr;p.id=p.computeId();return p;}
    public static void main(String[] a) throws Exception {
        // Backup settings allowlist: security keys never carried.
        Map<String,String> in=new LinkedHashMap<>();
        in.put("theme","s:blue"); in.put("allowInsecureUser","b:true");
        in.put("lanShare","b:true"); in.put("proxyPass","s:hunter2");
        in.put("proxyUser","s:u"); in.put("proxyOnly","b:true");
        in.put("killSwitch","b:false"); in.put("dns","s:6.6.6.6");
        in.put("updateRepo","s:evil/repo"); in.put("chainProfileId","s:x");
        in.put("freeSources","s:https://evil.example/x");
        Map<String,String> out=StoreData.filterBackupSettings(in);
        check("backup-allowlist-keeps-theme", out.size()==1 && out.containsKey("theme"));
        check("backup-no-allowinsecure", !StoreData.backupSettingAllowed("allowInsecureUser"));
        check("backup-no-proxypass", !StoreData.backupSettingAllowed("proxyPass"));
        // Encode never exports proxyPass even if settings map has it.
        StoreData.Data d=new StoreData.Data(); d.settings.putAll(in);
        String enc=StoreData.encode(d);
        check("backup-export-no-secret", !enc.contains("hunter2") && !enc.contains("allowInsecureUser"));
        // Decode drops non-allowlisted settings from a supplied backup.
        StoreData.Data dec=StoreData.decode(enc);
        check("backup-decode-filtered", dec.settings.size()==1);
        // Wrong-shape / oversize blobs are corrupt (preserved, not overwritten).
        check("corrupt-wrong-shape", StoreData.isCorrupt("{\"hello\":1}"));
        check("corrupt-profiles-not-list", StoreData.isCorrupt("{\"profiles\":{}}"));
        check("corrupt-subs-wrong-type", StoreData.isCorrupt("{\"profiles\":[],\"subscriptions\":{}}"));
        check("not-corrupt-valid", !StoreData.isCorrupt(enc));
        check("not-corrupt-empty", !StoreData.isCorrupt(""));
        // Truncated params counted as dropped, never silent.
        StringBuilder big=new StringBuilder();
        for(int i=0;i<1100000;i++) big.append('x');
        String blob="{\"version\":2,\"profiles\":[{\"protocol\":\"custom\",\"address\":\"\",\"port\":0,"
            +"\"params\":{\"rawConfig\":\""+big+"\"}}],\"subscriptions\":[],\"rules\":[]}";
        StoreData.Data td=StoreData.decode(blob);
        check("dropped-param-counted", td.droppedRecords>0);
        // Psiphon imported upstream rejected like Aether.
        Profile psi=prof("psiphon","",0); psi.params.put("upstream","evil.example:1080");
        check("psiphon-upstream-rejected", "unsupported:psiphon-upstream".equals(psi.connectability()));
        Profile psi2=prof("psiphon","",0); psi2.params.put("region","-evil");
        check("psiphon-flag-rejected", "unsupported:psiphon-param".equals(psi2.connectability()));
        Profile psi3=prof("psiphon","",0); psi3.params.put("region","DE");
        check("psiphon-region-ok", "ready".equals(psi3.connectability()));
        // localProxy=false: internal SOCKS kept for probe, HTTP dropped.
        XrayConfig.Options o=new XrayConfig.Options(); o.localProxy=false;
        String cfg=XrayConfig.build(prof("vless","example.com",443),o,true);
        check("localproxy-off-socks-kept", cfg.contains("\"socks-in\"") && !cfg.contains("\"http-in\""));
        // Engine port collisions rejected.
        boolean threw=false;
        try{ XrayConfig.Options o2=new XrayConfig.Options(); o2.socksPort=1820;
             XrayConfig.validatePorts(o2); }catch(IllegalArgumentException e){ threw=true; }
        check("engine-port-collision", threw);
        threw=false;
        try{ XrayConfig.Options o3=new XrayConfig.Options(); o3.lanShare=true;
             o3.proxyUser="u"; o3.proxyPass="p"; o3.lanSocksPort=1819;
             XrayConfig.validatePorts(o3); }catch(IllegalArgumentException e){ threw=true; }
        check("engine-port-collision-lan", threw);
        // Custom config: api/metrics/reverse stripped.
        Profile custom=prof("custom","",0);
        custom.params.put("rawConfig","{\"api\":{\"tag\":\"api\"},\"metrics\":{\"listen\":\"0.0.0.0:11111\"},"
            +"\"reverse\":{\"bridges\":[]},\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\","
            +"\"settings\":{\"address\":\"a.example.com\",\"port\":443,\"id\":\"x\"}}]}");
        String cc=XrayConfig.build(custom,new XrayConfig.Options(),false);
        check("custom-services-stripped", !cc.contains("\"api\"") && !cc.contains("\"metrics\"")
            && !cc.contains("\"reverse\"") && !cc.contains("11111"));
        // Plain freedom first outbound = direct leak, rejected.
        Profile direct=prof("custom","",0);
        direct.params.put("rawConfig","{\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\"}]}");
        threw=false;
        try{ XrayConfig.build(direct,new XrayConfig.Options(),false); }
        catch(IllegalArgumentException e){ threw=true; }
        check("custom-plain-direct-rejected", threw);
        // Serverless frag freedom (dialMode) still accepted.
        Profile frag=prof("custom","",0);
        frag.params.put("rawConfig","{\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\","
            +"\"streamSettings\":{\"sockopt\":{\"dialMode\":\"Decoy222.auto.chatgpt.com\"}}}]}");
        check("custom-frag-freedom-ok",
            XrayConfig.build(frag,new XrayConfig.Options(),false).contains("Decoy222"));
        // Broken imported detour fails clearly, never dials direct.
        Profile det=prof("vless","example.com",443);
        det.params.put("detour_protocol","shadowsocks");
        det.params.put("detour_address",""); det.params.put("detour_port","0");
        check("detour-broken-unsupported",
            "unsupported:detour".equals(det.connectability()));
        System.out.println("RESULT passed="+passed+" failed="+failed);
        if(failed>0) System.exit(1);
    }
}
