package com.ali.icyng;
public class V245Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    public static void main(String[] a) throws Exception {
        // Scan convergence: no cap while nothing found.
        AetherEngine.ScanSession none=new AetherEngine.ScanSession();
        check("scan-none-never-enough", !none.enoughCandidates(99)
            && !none.enoughCandidates(10000));
        // One healthy candidate >70ms: hunt 3 more rounds, then finish.
        AetherEngine.ScanSession s=new AetherEngine.ScanSession();
        s.nextRound();
        check("scan-record", s.record("1.2.3.4:443", 180));
        check("scan-first-healthy-enough", s.enoughCandidates(1)
            && s.enoughCandidates(3));
        check("scan-converges", s.enoughCandidates(4));
        check("scan-best-kept", "1.2.3.4:443".equals(s.bestEndpoint())
            && s.bestPingMs()==180);
        // First healthy wins; later lower ping ignored (v2.56).
        AetherEngine.ScanSession s2=new AetherEngine.ScanSession();
        s2.nextRound(); s2.record("1.1.1.1:443",300);
        s2.nextRound(); s2.record("2.2.2.2:443",120);
        check("scan-first-wins", "1.1.1.1:443".equals(s2.bestEndpoint()));
        // Sample cap per endpoint.
        AetherEngine.ScanSession s3=new AetherEngine.ScanSession();
        s3.nextRound();
        for(int i=0;i<50;i++) s3.record("3.3.3.3:443",100+i);
        check("scan-sample-cap", s3.sampleCount()<=9);
        // Cancel records nothing.
        AetherEngine.ScanSession s4=new AetherEngine.ScanSession();
        s4.cancel();
        check("scan-cancel-no-record", !s4.record("4.4.4.4:443",50)
            && !s4.hasResult());
        // Round timeout extra capped.
        check("scan-round-timeout-cap",
            AetherEngine.ScanSession.roundTimeoutMs("turbo",100)==25_000
            && AetherEngine.ScanSession.roundTimeoutMs("turbo",1)==15_000);
        // Widget tiers by real height.
        check("widget-tiers", Health.widgetTier(110,40)==0
            && Health.widgetTier(280,110)==1
            && Health.widgetTier(280,180)==2
            && Health.widgetTier(280,250)==2
            && Health.widgetTier(150,220)==0);
        // Speed smoothing: chunky zero decays, sustained zero ends 0.
        check("speed-smooth", Health.smoothSpeed(0,100000)==100000
            && Health.smoothSpeed(100000,0)==50000
            && Health.smoothSpeed(1500,0)==0
            && Health.smoothSpeed(100000,100000)==100000);
        long v=800000; for(int i=0;i<30;i++) v=Health.smoothSpeed(v,0);
        check("speed-smooth-converges-zero", v==0);
        // Home display speed includes direct, clamps negatives.
        check("display-speed", Health.displaySpeed(100,50)==150
            && Health.displaySpeed(-5,50)==50
            && Health.displaySpeed(0,0)==0);
        // Stats double-count: proxy present => chain tags excluded.
        long[] st=Health.sumProxyStats(
            "proxy,uplink,100;proxy,downlink,200;frag,uplink,100;"
            +"frag,downlink,200;direct,uplink,50;direct,downlink,60");
        check("stats-no-double-count", st[0]==100 && st[1]==200);
        // Custom-only still counts.
        long[] st2=Health.sumProxyStats(
            "frag,uplink,100;frag,downlink,200;direct,uplink,50");
        check("stats-custom-only", st2[0]==100 && st2[1]==200);
        // Balancer members sum, chain excluded.
        long[] st3=Health.sumProxyStats(
            "proxy-a,uplink,10;proxy-b,uplink,20;chain,uplink,30");
        check("stats-balancer", st3[0]==30);
        // Imported inbound credentials replaced by session account.
        String cj="[{\"remarks\":\"Serverless-oob\","
            +"\"inbounds\":[{\"tag\":\"mixed-in\",\"port\":10808,"
            +"\"protocol\":\"mixed\",\"settings\":{\"auth\":\"password\","
            +"\"accounts\":[{\"user\":\"imported\",\"pass\":\"known\"}]}}],"
            +"\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"direct\"}]}]";
        java.util.List<Profile> cp=Profile.parseImport(cj);
        XrayConfig.Options co=new XrayConfig.Options();
        co.loopbackUser="icyng"; co.loopbackPass="session-secret";
        String built=XrayConfig.build(cp.get(0),co,true);
        check("custom-imported-creds-replaced",
            !built.contains("imported") && !built.contains("known")
            && built.contains("session-secret"));
        // Numeric private spellings across guards.
        check("private-spellings", Routing.privateLiteralHost("2130706433")
            && Routing.privateLiteralHost("127.1")
            && Routing.privateLiteralHost("0177.0.0.1")
            && Routing.privateLiteralHost("0x7f000001")
            && Routing.privateLiteralHost("0x7f.1")
            && !Routing.privateLiteralHost("8.8.8.8")
            && !Routing.privateLiteralHost("example.com"));
        check("tun-addr", Routing.isValidTunAddrV4("172.19.0.1")
            && Routing.isValidTunAddrV4("10.0.0.2")
            && !Routing.isValidTunAddrV4("172.19.0.0")
            && !Routing.isValidTunAddrV4("172.19.0.3")
            && !Routing.isValidTunAddrV4("8.8.8.8")
            && !Routing.isValidTunAddrV4("127.0.0.1")
            && !Routing.isValidTunAddrV4("+172.19.0.1")
            && !Routing.isValidTunAddrV4("0172.19.0.1"));
        check("sub-userinfo-rejected",
            !Subscription.validateUrl("https://user:pass@example.com/sub").isEmpty());
        // Non-proxy inbound dropped, tunnel kept.
        String cj2="[{\"remarks\":\"Serverless-oob\","
            +"\"inbounds\":[{\"tag\":\"mixed-in\",\"port\":10808,\"protocol\":\"mixed\"},"
            +"{\"tag\":\"door\",\"port\":19090,\"protocol\":\"dokodemo-door\"},"
            +"{\"tag\":\"tls-decrypt\",\"port\":11666,\"protocol\":\"tunnel\"}],"
            +"\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"direct\"}]}]";
        String built2=XrayConfig.build(Profile.parseImport(cj2).get(0),co,true);
        check("custom-inbound-whitelist", !built2.contains("dokodemo")
            && built2.contains("tunnel"));
        check("back-actions", Health.backAction(true,true,true,true,1)==1
            && Health.backAction(false,true,true,false,1)==2
            && Health.backAction(false,false,true,false,1)==3
            && Health.backAction(false,false,false,true,4)==4
            && Health.backAction(false,false,false,false,2)==5
            && Health.backAction(false,false,false,false,0)==0);
        // HTTP/3 settable/saveable/applied even with fragment on.
        AetherEditor.Fields hf=new AetherEditor.Fields();
        hf.protocol="masque"; hf.transport="h3"; hf.fragment=true;
        hf.opener="auto";
        Profile hp=AetherEditor.toProfile(hf,null);
        check("h3-save-applied", "h3".equals(hp.param("transport"))
            && AetherEditor.validate(hf).isEmpty()
            && AetherEngine.buildArgs(hp,"<native>","<data>")
                    .contains("--h3"));
        AetherEditor.Fields hf2=new AetherEditor.Fields();
        hf2.protocol="masque"; hf2.transport="h2"; hf2.opener="auto";
        Profile hp2=AetherEditor.toProfile(hf2,null);
        check("h2-save-applied", "h2".equals(hp2.param("transport"))
            && AetherEngine.buildArgs(hp2,"<native>","<data>")
                    .contains("--h2"));
        // WARP key round-trip through profile save/reopen.
        AetherEditor.Fields kf=new AetherEditor.Fields();
        kf.protocol="wg"; kf.privateKey="synthetic-private";
        kf.publicKey="synthetic-public";
        Profile kp=AetherEditor.toProfile(kf,null);
        AetherEditor.Fields kf2=AetherEditor.fromProfile(kp);
        check("warp-key-roundtrip",
            "synthetic-private".equals(kf2.privateKey)
            && "synthetic-public".equals(kf2.publicKey));
        System.out.println("V245: "+passed+" passed, "+failed+" failed");
        if(failed>0) System.exit(1);
    }
}
