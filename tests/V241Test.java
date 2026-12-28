package com.ali.icyng;
import java.util.*;
public class V241Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    public static void main(String[] a){
        // favoriteIds >4096 chars survives encode/decode (audit v2.40)
        StoreData.Data d=new StoreData.Data();
        StringBuilder fav=new StringBuilder();
        for(int i=0;i<200;i++){ if(i>0)fav.append(','); fav.append(String.format("p%024d",i)); }
        d.settings.put("favoriteIds",fav.toString());
        StoreData.Data back=StoreData.decode(StoreData.encode(d));
        check("favoriteIds-200-roundtrip",
            fav.toString().equals(back.settings.get("favoriteIds")));
        check("favoriteIds-not-dropped", back.droppedRecords==0);
        // oversized non-favorite setting counted, not silent
        StoreData.Data d2=new StoreData.Data();
        char[] big=new char[5000]; Arrays.fill(big,'x');
        d2.settings.put("theme",new String(big));
        StoreData.Data back2=StoreData.decode(StoreData.encode(d2));
        check("oversized-setting-counted", back2.droppedRecords>0
            && !back2.settings.containsKey("theme"));
        // user rename survives subscription refresh; id unchanged by flag
        Profile old=Profile.parse("vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#Upstream");
        old.name="My Name"; old.params.put("userName","1");
        old.subscriptionId="s1"; old.manual=false; old.id=old.computeId();
        Profile fresh=Profile.parse("vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#Upstream2");
        check("userName-not-identity", old.id.equals(fresh.id));
        Subscription sub=new Subscription(); sub.id="s1"; sub.url="https://x.example/sub";
        Subscription.MergeResult mr=Subscription.merge(
            new ArrayList<>(Arrays.asList(old)),sub,
            new ArrayList<>(Arrays.asList(fresh)),old.id,false);
        check("rename-survives-refresh", mr.profiles.size()==1
            && "My Name".equals(mr.profiles.get(0).name)
            && "1".equals(mr.profiles.get(0).param("userName")));
        // without the flag, upstream rename still applies
        Profile old2=Profile.parse("vless://22222222-2222-2222-2222-222222222222@b.example:443?security=tls#Old");
        old2.subscriptionId="s1"; old2.manual=false;
        Profile fresh2=Profile.parse("vless://22222222-2222-2222-2222-222222222222@b.example:443?security=tls#New");
        Subscription.MergeResult mr2=Subscription.merge(
            new ArrayList<>(Arrays.asList(old2)),sub,
            new ArrayList<>(Arrays.asList(fresh2)),old2.id,false);
        check("upstream-rename-applies", mr2.profiles.size()==1
            && "New".equals(mr2.profiles.get(0).name));
        // rename sanitize caps + strips bidi
        String clean=Profile.sanitizeName("ab\u202ecd");
        check("rename-sanitize-bidi", "abcd".equals(clean));
        // subscription refresh clears ping (owner)
        old.pingMs=88; old.tcpPingMs=44; old.lastPingKind="real";
        Profile fresh3=Profile.parse("vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#Upstream3");
        Subscription.MergeResult mr3=Subscription.merge(
            new ArrayList<>(Arrays.asList(old)),sub,
            new ArrayList<>(Arrays.asList(fresh3)),old.id,false);
        check("sub-refresh-clears-ping", mr3.profiles.size()==1
            && mr3.profiles.get(0).pingMs==-2
            && mr3.profiles.get(0).tcpPingMs==-2
            && mr3.profiles.get(0).lastPingKind.isEmpty());
        // late ping result after refresh is stale, never resurrects
        long epoch0=Health.PING_EPOCH.get();
        Subscription.merge(new ArrayList<>(),sub,new ArrayList<>(),"",false);
        check("ping-epoch-stale-after-refresh", Health.pingResultStale(epoch0)
            && !Health.pingResultStale(Health.PING_EPOCH.get()));
        // QR content never empty: custom profile falls back to JSON
        Profile custom=new Profile(); custom.protocol="custom";
        custom.name="C"; custom.params.put("rawConfig","{\"outbounds\":[]}");
        String qrJson=StoreData.profileJson(custom);
        check("qr-custom-json-nonempty", qrJson.length()>10
            && qrJson.contains("custom"));
        Profile vl=Profile.parse("vless://11111111-1111-1111-1111-111111111111@a.example:443?security=reality&pbk=abc&sid=01&flow=xtls-rprx-vision#R");
        check("qr-vless-reality-link", vl.toLink().startsWith("vless://"));
        check("switch-on-tap-connected", Health.switchOnTap(true,false,"a","b")
            && Health.switchOnTap(false,true,"a","b")
            && !Health.switchOnTap(true,false,"a","a")
            && !Health.switchOnTap(false,false,"a","b"));
        // scan speed budgets (owner: much faster, best ping not first)
        check("scan-probe-interval", AetherEngine.ScanSession.PROBE_INTERVAL_MS==50);
        check("scan-probe-timeout", AetherEngine.ScanSession.probeTimeoutMs(false)==1200
            && AetherEngine.ScanSession.probeTimeoutMs(true)==2500);
        check("scan-settle", AetherEngine.ScanSession.SETTLE_MS==1000);
        AetherEngine.ScanSession ss=new AetherEngine.ScanSession();
        ss.record("1.1.1.1:443",300);
        check("scan-first-healthy-enough", ss.enoughCandidates(1));
        ss.record("2.2.2.2:443",120); ss.record("3.3.3.3:443",200);
        ss.record("4.4.4.4:443",180); ss.record("5.5.5.5:443",160);
        ss.record("6.6.6.6:443",140);
        check("scan-first-wins", "1.1.1.1:443".equals(ss.bestEndpoint())
            && ss.enoughCandidates(6));
        // immediate cancel: stop() aborts an in-flight probe to a
        // blackhole SOCKS listener well under its 10s timeout
        try {
            java.net.ServerSocket blackhole=new java.net.ServerSocket(0,1,
                java.net.InetAddress.getByName("127.0.0.1"));
            Thread accepter=new Thread(()->{
                try { java.net.Socket s=blackhole.accept();
                      Thread.sleep(15000); s.close(); }
                catch(Exception ignored){}
            }); accepter.setDaemon(true); accepter.start();
            AetherEngine eng=new AetherEngine();
            long[] result={0}; long t0=System.currentTimeMillis();
            Thread probe=new Thread(()->{
                result[0]=eng.probeSocksOnce(blackhole.getLocalPort(),10000,0);
            }); probe.setDaemon(true); probe.start();
            Thread.sleep(400);
            eng.stop();
            probe.join(3000);
            long elapsed=System.currentTimeMillis()-t0;
            System.out.println("cancel-probe elapsedMs="+elapsed+" result="+result[0]);
            check("scan-cancel-immediate", !probe.isAlive() && elapsed<3000);
            blackhole.close();
        } catch(Exception e){ check("scan-cancel-immediate", false); }
        System.out.println("V241Test: "+passed+" PASS, "+failed+" FAIL");
        if(failed>0) System.exit(1);
    }
}
