package com.ali.icyng;
import java.util.*;
public class V240Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    public static void main(String[] a){
        // fetch gate decision
        check("fetch-connecting-defers", "defer".equals(Updater.fetchDecision(true,10808)));
        check("fetch-connected-socks", "socks".equals(Updater.fetchDecision(false,10808)));
        check("fetch-idle-direct", "direct".equals(Updater.fetchDecision(false,0)));
        // routing CIDR halves single rule
        Routing.Rule r=new Routing.Rule("a","direct");
        r.ips.addAll(Arrays.asList("0.0.0.0/1","128.0.0.0/1"));
        check("routing-cidr-halves", Routing.isCatchAll(r)
            && "catch-all-direct".equals(Routing.validate(r)));
        Routing.Rule r6=new Routing.Rule("b","direct");
        r6.ips.addAll(Arrays.asList("::/1","8000::/1"));
        check("routing-cidr6-halves", Routing.isCatchAll(r6));
        Routing.Rule scoped=new Routing.Rule("c","direct");
        scoped.ips.add("10.0.0.0/8");
        check("routing-cidr-scoped-ok", !Routing.isCatchAll(scoped));
        // across rules
        Routing.Rule h1=new Routing.Rule("h1","direct"); h1.ips.add("0.0.0.0/1");
        Routing.Rule h2=new Routing.Rule("h2","direct"); h2.ips.add("128.0.0.0/1");
        List<Routing.Rule> halves=new ArrayList<>(Arrays.asList(h1,h2));
        check("routing-cidr-union-rules", "catch-all-direct".equals(Routing.validateAll(halves)));
        check("routing-cidr-union-disabled", Routing.disableCatchAllUnion(halves)==2 && !h1.enabled && !h2.enabled);
        // universal regexp
        Routing.Rule rx=new Routing.Rule("rx","direct"); rx.domains.add("regexp:^.*$");
        check("routing-regexp-universal", Routing.isCatchAll(rx));
        // localhost. private endpoint
        Profile p=Profile.parse("psiphon://?dns=localhost.#x");
        check("psiphon-localhost-dot", p!=null && !p.isConnectable());
        check("unsafe-dns-localhost-dot", XrayConfig.isUnsafeDnsHost("localhost."));
        // handshake_via private url
        Profile hs=Profile.parse("aether://?protocol=masque&http3=1&psiphon=on&handshake_via=US%7Chttp%3A%2F%2F192.168.1.1%2F#x");
        check("handshake-via-private", hs==null || !hs.isConnectable());
        // subscription octal single label
        check("sub-octal-single", !"".equals(Subscription.validateUrl("https://01200000001/x")));
        check("sub-public-ok", "".equals(Subscription.validateUrl("https://example.com/x")));
        // custom private dns/socks outbound + log/observatory strip + cert file
        Map<String,Object> cfg=new LinkedHashMap<>();
        List<Object> obs=new ArrayList<>();
        Map<String,Object> proxy=new LinkedHashMap<>(); proxy.put("protocol","vless"); proxy.put("tag","proxy"); obs.add(proxy);
        Map<String,Object> dns=new LinkedHashMap<>(); dns.put("protocol","dns"); dns.put("tag","dns-out");
        Map<String,Object> ds=new LinkedHashMap<>(); ds.put("address","192.168.1.1"); ds.put("port",53); dns.put("settings",ds); obs.add(dns);
        cfg.put("outbounds",obs);
        boolean rejected=false;
        try { XrayConfig.rejectPrivateCustomOutbounds(cfg); } catch (IllegalArgumentException e){ rejected=true; }
        check("custom-private-dns-outbound", rejected);
        // finalMask shell
        Map<String,Object> ob=new LinkedHashMap<>(); ob.put("protocol","freedom");
        Map<String,Object> ss=new LinkedHashMap<>();
        Map<String,Object> fm=new LinkedHashMap<>();
        Map<String,Object> shell=new LinkedHashMap<>(); shell.put("foo","bar");
        fm.put("tcp",Arrays.asList(shell)); ss.put("finalMask",fm); ob.put("streamSettings",ss);
        check("finalmask-shell-not-frag", !XrayConfig.hasFragMech(ob));
        Map<String,Object> real=new LinkedHashMap<>(); real.put("type","fragment");
        fm.put("tcp",Arrays.asList(real));
        check("finalmask-typed-frag", XrayConfig.hasFragMech(ob));
        // cert file strip
        Map<String,Object> tls=new LinkedHashMap<>();
        Map<String,Object> cert=new LinkedHashMap<>();
        cert.put("certificateFile","/x/mycert.crt"); cert.put("keyFile","/x/mycert.key"); cert.put("usage","encipherment");
        tls.put("certificates",new ArrayList<>(Arrays.asList(cert)));
        XrayConfig.stripVerifyCertificates(tls);
        check("cert-file-stripped", !tls.containsKey("certificates"));
        System.out.println("V240: "+passed+" PASS "+failed+" FAIL");
        if(failed>0) System.exit(1);
    }
}
