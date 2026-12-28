package com.ali.icyng;
import java.io.*;
import java.net.*;
import java.util.*;
public class V244ATest {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    static Profile prof(String proto,String addr,int port){
        Profile p=new Profile();p.protocol=proto;p.address=addr;
        p.port=port;p.name=proto;p.id=p.computeId();return p;
    }

    /** Minimal SOCKS5 server over piped streams (this VM
     *  intercepts Java loopback sockets, so no real listener);
     *  requires user/pass and records what the client sent. */
    static class FakeSocks implements Runnable {
        final PipedInputStream serverIn=new PipedInputStream();
        final PipedOutputStream serverOut=new PipedOutputStream();
        final PipedInputStream clientIn=new PipedInputStream();
        final PipedOutputStream clientOut=new PipedOutputStream();
        volatile String seenUser="", seenPass="", seenHost="";
        volatile int seenPort=-1;
        volatile boolean authRejected=false;
        FakeSocks() throws Exception {
            serverIn.connect(clientOut);
            clientIn.connect(serverOut);
        }
        public void run(){
            try{
                InputStream in=serverIn;
                OutputStream out=serverOut;
                int ver=in.read(), n=in.read();
                byte[] methods=new byte[n];
                int off=0; while(off<n){int r=in.read(methods,off,n-off); if(r<0)break; off+=r;}
                boolean offersAuth=false;
                for(byte m:methods) if(m==2) offersAuth=true;
                if(ver!=5||!offersAuth){out.write(new byte[]{5,(byte)0xFF});out.flush();return;}
                out.write(new byte[]{5,2});out.flush();
                int aver=in.read(), ulen=in.read();
                byte[] u=new byte[ulen]; off=0;
                while(off<ulen){int r=in.read(u,off,ulen-off); if(r<0)break; off+=r;}
                int plen=in.read(); byte[] pw=new byte[plen]; off=0;
                while(off<plen){int r=in.read(pw,off,plen-off); if(r<0)break; off+=r;}
                seenUser=new String(u,"UTF-8"); seenPass=new String(pw,"UTF-8");
                boolean ok=aver==1&&"icyng".equals(seenUser)
                        &&"synthetic-pass".equals(seenPass);
                authRejected=!ok;
                out.write(new byte[]{1,(byte)(ok?0:1)});out.flush();
                if(!ok) return;
                int rver=in.read(), cmd=in.read(); in.read();
                int atyp=in.read();
                if(rver!=5||cmd!=1||atyp!=3) return;
                int hlen=in.read(); byte[] h=new byte[hlen]; off=0;
                while(off<hlen){int r=in.read(h,off,hlen-off); if(r<0)break; off+=r;}
                seenHost=new String(h,"UTF-8");
                seenPort=(in.read()<<8)|in.read();
                out.write(new byte[]{5,0,0,1,127,0,0,1,0,0});out.flush();
                int b=in.read(); if(b>=0){out.write(b);out.flush();}
            }catch(Exception ignored){}
        }
    }

    public static void main(String[] a) throws Exception {
        // 1) Stale stats thread must not publish/zero new session.
        check("stats-publish-own-gen",
            Health.statsPublishAllowed(7,7,true,true));
        check("stats-publish-stale-gen",
            !Health.statsPublishAllowed(6,7,true,true));
        check("stats-publish-not-owner",
            !Health.statsPublishAllowed(7,7,true,false));
        check("stats-publish-stopped",
            !Health.statsPublishAllowed(7,7,false,true));

        // 2) Health verdict: not solely frozen byte counters.
        check("health-probe-ok-alive",
            Health.healthProbeVerdict(true,0,-1,0)
                ==Health.ProbeVerdict.ALIVE);
        check("health-bytes-advance-alive",
            Health.healthProbeVerdict(false,300_000,60_000,0)
                ==Health.ProbeVerdict.ALIVE);
        check("health-stale-stats-inconclusive",
            Health.healthProbeVerdict(false,0,60_000,0)
                ==Health.ProbeVerdict.INCONCLUSIVE);
        check("health-no-stats-yet-inconclusive",
            Health.healthProbeVerdict(false,0,-1,0)
                ==Health.ProbeVerdict.INCONCLUSIVE);
        check("health-heavy-load-inconclusive",
            Health.healthProbeVerdict(false,0,1_000,2_000_000)
                ==Health.ProbeVerdict.INCONCLUSIVE);
        check("health-fresh-stats-dead",
            Health.healthProbeVerdict(false,0,1_000,0)
                ==Health.ProbeVerdict.DEAD);

        // 3) Live ping under heavy load (direct counts too).
        long total=Health.totalSpeedBytesPerSec(100,200,300,400);
        check("total-speed-incl-direct", total==1000);
        check("liveping-start-light",
            Health.livePingShouldStart(500_000));
        check("liveping-start-heavy-direct",
            !Health.livePingShouldStart(
                Health.totalSpeedBytesPerSec(0,0,600_000,600_000)));
        check("liveping-accept-light",
            Health.livePingAccept(120,100_000,200_000));
        check("liveping-reject-load-spike",
            !Health.livePingAccept(900,100_000,5_000_000));
        check("liveping-reject-failed",
            !Health.livePingAccept(-1,0,0));

        // 4) MITM/Serverless watchdog.
        check("watchdog-alive",
            Health.watchdogAction(true,true,0,true)
                ==Health.WatchdogAction.NONE);
        check("watchdog-core-dead-restart",
            Health.watchdogAction(false,false,1,true)
                ==Health.WatchdogAction.RESTART);
        check("watchdog-core-dead-noauto-stop",
            Health.watchdogAction(false,false,1,false)
                ==Health.WatchdogAction.STOP_ERROR);
        check("watchdog-socks-miss-1-2-wait",
            Health.watchdogAction(true,false,2,true)
                ==Health.WatchdogAction.NONE);
        check("watchdog-socks-miss-3-restart",
            Health.watchdogAction(true,false,3,true)
                ==Health.WatchdogAction.RESTART);

        // 5) Geo asset guard at connect.
        check("geo-bundled-exact",
            Health.geoAssetUsable(true,1000,1000,false));
        check("geo-bundled-truncated",
            !Health.geoAssetUsable(true,500,1000,false));
        check("geo-missing",
            !Health.geoAssetUsable(false,0,1000,false));
        check("geo-empty",
            !Health.geoAssetUsable(true,0,0,false));
        check("geo-user-updated-any-size",
            Health.geoAssetUsable(true,1234,1000,true));
        check("geo-unknown-size-nonempty",
            Health.geoAssetUsable(true,1234,-1,false));

        // 6) Loopback proxy auth in generated configs.
        Profile v=prof("vless","example.com",443);
        v.credential="11111111-1111-1111-1111-111111111111";
        v.params.put("security","tls");
        XrayConfig.Options o=new XrayConfig.Options();
        o.loopbackUser="icyng"; o.loopbackPass="synthetic-pass";
        String cfg=XrayConfig.build(v,o);
        check("loopback-socks-auth",
            cfg.contains("\"tag\":\"socks-in\"")
            && cfg.contains("\"auth\":\"password\"")
            && cfg.contains("\"user\":\"icyng\""));
        check("loopback-no-noauth", !cfg.contains("\"auth\":\"noauth\""));
        int httpIn=cfg.indexOf("\"tag\":\"http-in\"");
        check("loopback-http-auth", httpIn>=0
            && cfg.substring(httpIn).contains("\"accounts\"")
            && cfg.substring(httpIn).contains("synthetic-pass"));
        // Half credentials rejected.
        boolean threw=false;
        try{ XrayConfig.Options bad=new XrayConfig.Options();
             bad.loopbackUser="icyng"; XrayConfig.build(v,bad); }
        catch(IllegalArgumentException e){ threw=true; }
        check("loopback-half-creds-rejected", threw);
        // shallowCopy keeps loopback/engine creds (buildSocksHop).
        XrayConfig.Options copy=XrayConfig.shallowCopy(o);
        check("shallow-copy-loopback-creds",
            "icyng".equals(copy.loopbackUser)
            && "synthetic-pass".equals(copy.loopbackPass));

        // Custom MITM/Serverless mixed inbound gets session auth.
        Profile c=prof("custom","",0);
        c.params.put("rawConfig",
            "{\"inbounds\":[{\"tag\":\"mixed-in\",\"protocol\":\"mixed\","
            +"\"port\":10808,\"settings\":{\"udp\":true}}],"
            +"\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\","
            +"\"settings\":{}},{\"tag\":\"direct\","
            +"\"protocol\":\"freedom\"}]}");
        String cc=XrayConfig.build(c,o);
        check("custom-mixed-auth", cc.contains("mixed-in")
            && cc.contains("\"auth\":\"password\"")
            && cc.contains("\"user\":\"icyng\"")
            && !cc.contains("\"auth\":\"noauth\""));

        // sing-box engine inbound users + Xray hop credentials.
        Profile tuic=Profile.parse(
            "tuic://11111111-2222-3333-4444-555555555555:synthetic-pass"
            +"@example.com:443?congestion_control=bbr&sni=example.com#T");
        String sb=SingBoxEngine.buildConfig(tuic,"icyng","synthetic-pass");
        check("singbox-inbound-users", sb.contains("\"users\"")
            && sb.contains("\"username\":\"icyng\""));
        XrayConfig.Options hopO=new XrayConfig.Options();
        hopO.loopbackUser="icyng"; hopO.loopbackPass="synthetic-pass";
        hopO.engineSocksUser="icyng";
        hopO.engineSocksPass="synthetic-pass";
        String hop=XrayConfig.buildSocksHop(
            SingBoxEngine.SOCKS_PORT,hopO);
        check("engine-hop-presents-creds",
            hop.contains("\"user\":\"icyng\"")
            && hop.contains("\"pass\":\"synthetic-pass\""));

        // Authenticated SOCKS handshake over piped streams.
        FakeSocks fake=new FakeSocks();
        Thread t=new Thread(fake); t.setDaemon(true); t.start();
        Health.socksHandshake(fake.clientIn,fake.clientOut,
                "icyng","synthetic-pass","example.com",443);
        fake.clientOut.write(42); fake.clientOut.flush();
        check("socks-auth-stream", fake.clientIn.read()==42);
        t.join(3000);
        check("socks-auth-sent", "icyng".equals(fake.seenUser)
            && "synthetic-pass".equals(fake.seenPass)
            && "example.com".equals(fake.seenHost)
            && fake.seenPort==443 && !fake.authRejected);
        FakeSocks fake2=new FakeSocks();
        Thread t2=new Thread(fake2); t2.setDaemon(true); t2.start();
        boolean rejected=false;
        try{ Health.socksHandshake(fake2.clientIn,fake2.clientOut,
                "icyng","wrong-pass","example.com",443); }
        catch(Exception e){ rejected=true; }
        t2.join(3000);
        check("socks-wrong-pass-rejected", rejected&&fake2.authRejected);

        check("scan-probe-fast-early", AetherEngine.ScanSession.probeTimeoutMs(false,1)==1200);
        check("scan-probe-escalates", AetherEngine.ScanSession.probeTimeoutMs(false,3)==2400
            && AetherEngine.ScanSession.probeTimeoutMs(false,5)==4800
            && AetherEngine.ScanSession.probeTimeoutMs(true,5)==10000);
        check("scan-no-cap", !new AetherEngine.ScanSession().enoughCandidates(99));
        System.out.println("V244ATest: "+passed+" PASS, "+failed+" FAIL");
        if(failed>0) System.exit(1);
    }
}
