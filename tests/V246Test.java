package com.ali.icyng;
public class V246Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    public static void main(String[] a) throws Exception {
        // No overall cap: elapsed time alone never stops a live wait.
        check("nocap-deadline", !Health.deadlineExceeded(999_999_999L, 0)
            && !Health.deadlineExceeded(999_999_999L, -1)
            && Health.deadlineExceeded(30_000, 30_000)
            && !Health.deadlineExceeded(29_999, 30_000));
        check("nocap-verdict-slow-healthy",
            Health.waitVerdict(false, true, 3_600_000, 0)==0);
        check("nocap-verdict-cancel",
            Health.waitVerdict(true, true, 0, 0)==1);
        check("nocap-verdict-engine-dead",
            Health.waitVerdict(false, false, 0, 0)==1);
        check("bounded-trial-verdict",
            Health.waitVerdict(false, true, 25_000, 25_000)==2
            && Health.waitVerdict(false, true, 24_999, 25_000)==0);
        // WARP identity: base "config" file counts (was missed).
        check("identity-files", AetherEngine.isIdentityFile("config")
            && AetherEngine.isIdentityFile("config-secondary.toml")
            && AetherEngine.isIdentityFile("aether.toml")
            && !AetherEngine.isIdentityFile("config.bak")
            && !AetherEngine.isIdentityFile("keys-backup-1")
            && !AetherEngine.isIdentityFile(null));
        // Transport normalization: editor transport wins, spellings.
        Profile p=new Profile();
        p.params.put("transport","h3"); p.params.put("httpVersion","h2");
        p.params.put("h2","1");
        check("transport-editor-wins", "h3".equals(AetherEngine.transportOf(p)));
        Profile p2=new Profile(); p2.params.put("transport","http/3");
        check("transport-http-slash-3", "h3".equals(AetherEngine.transportOf(p2)));
        Profile p3=new Profile(); p3.params.put("httpVersion","http/2");
        check("transport-alias-h2", "h2".equals(AetherEngine.transportOf(p3)));
        Profile p4=new Profile(); p4.params.put("h2","1");
        check("transport-stale-bool", "h2".equals(AetherEngine.transportOf(p4)));
        Profile p5=new Profile(); p5.params.put("transport","h3");
        p5.params.put("h2","1");
        check("transport-stale-bool-loses",
            "h3".equals(AetherEngine.transportOf(p5)));
        // buildArgs carries the normalized transport.
        Profile mp=new Profile(); mp.protocol="masque";
        mp.params.put("protocol","masque");
        mp.params.put("transport","http/3");
        mp.params.put("httpVersion","h2");
        java.util.List<String> args=AetherEngine.buildArgs(mp,"<native>","<data>");
        check("buildargs-h3", args.contains("--h3") && !args.contains("--h2"));
        // Local proxy off: no HTTP inbound; SOCKS internal only.
        Profile sp=new Profile(); sp.protocol="vless"; sp.address="example.com";
        sp.port=443; sp.credential="00000000-0000-4000-8000-000000000001";
        XrayConfig.Options o=new XrayConfig.Options();
        o.localProxy=false; o.loopbackUser="icyng"; o.loopbackPass="eph";
        String cfg=XrayConfig.build(sp,o,true);
        check("localproxy-off-no-http", !cfg.contains("\"http-in\"")
            && cfg.contains("\"socks-in\""));
        o.localProxy=true;
        String cfg2=XrayConfig.build(sp,o,true);
        check("localproxy-on-http", cfg2.contains("\"http-in\""));
        check("nonpublic-ranges", Routing.isPrivateIp("198.18.0.5")
            && Routing.isPrivateIp("224.0.0.1") && Routing.isPrivateIp("240.0.0.9")
            && Routing.isPrivateIp("192.0.0.8") && Routing.isPrivateIp("ff02::1")
            && Routing.isPrivateIp("100::1") && Routing.isPrivateIp("2001::1")
            && !Routing.isPrivateIp("8.8.8.8")
            && !Routing.isPrivateIp("2606:4700:4700::1111"));
        System.out.println("V246: "+passed+" passed, "+failed+" failed");
        if(failed>0) System.exit(1);
    }
}
