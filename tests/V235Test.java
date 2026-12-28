package com.ali.icyng;
import java.util.*;
public class V235Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    public static void main(String[] a){
        String[] links={
          "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&sni=example.com#v",
          "trojan://secret@example.com:443?security=tls#t",
          "hysteria2://secret@example.com:443?sni=example.com#h",
          "ss://YWVzLTI1Ni1nY206c2VjcmV0@example.com:8388#s",
          "socks5://user:pass@example.com:1080#so",
        };
        for(String link:links){
            Profile p=Profile.parse(link);
            check("parse-"+p.protocol, p!=null);
            StoreData.Data d=new StoreData.Data();
            d.profiles.add(p);
            StoreData.Data back=StoreData.decode(StoreData.encode(d));
            check("share-after-restart-"+p.protocol,
                back.profiles.size()==1
                && !back.profiles.get(0).rawLink.isEmpty()
                && !back.profiles.get(0).toLink().isEmpty());
            // second encode must not wipe the link
            StoreData.Data back2=StoreData.decode(StoreData.encode(back));
            check("share-second-restart-"+p.protocol,
                !back2.profiles.get(0).toLink().isEmpty());
        }
        // Manual/JSON profile with no rawLink synthesizes a link
        Profile m=new Profile();
        m.protocol="vless"; m.address="example.com"; m.port=443;
        m.credential="11111111-1111-1111-1111-111111111111";
        m.name="manual"; m.params.put("security","tls");
        m.params.put("sni","example.com"); m.refreshId();
        String syn=m.toLink();
        check("manual-synthesize", syn.startsWith("vless://"));
        Profile re=Profile.parse(syn);
        check("manual-synthesize-roundtrip",
            re!=null && "example.com".equals(re.address) && re.port==443);
        // VMess synthesize roundtrip
        Profile vm=new Profile();
        vm.protocol="vmess"; vm.address="example.com"; vm.port=443;
        vm.credential="11111111-1111-1111-1111-111111111111";
        vm.name="vm"; vm.params.put("security","tls");
        vm.params.put("type","ws"); vm.params.put("path","/ws");
        Profile vmr=Profile.parse(vm.toLink());
        check("vmess-synthesize-roundtrip",
            vmr!=null && "example.com".equals(vmr.address));
        // Pool cap 50
        XrayConfig.Options o=new XrayConfig.Options();
        o.balancerStrategy="leastPing";
        Profile main=Profile.parse(links[0]);
        o.pool=new ArrayList<>();
        for(int i=0;i<200;i++){
            Profile q=Profile.parse(
              "vless://11111111-1111-1111-1111-1111111111"
              +String.format("%02d",i%100)+"@example.com:"+(443+i)
              +"?security=tls#x"+i);
            q.pingMs=i; o.pool.add(q);
        }
        check("pool-capped-50",
            XrayConfig.effectivePool(main,o).size()<=50);
        // Full-config import cap
        StringBuilder js=new StringBuilder("[");
        for(int i=0;i<2100;i++){
            if(i>0) js.append(',');
            js.append("{\"inbounds\":[],\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\"}],\"remarks\":\"c")
              .append(i).append("\"}");
        }
        js.append("]");
        Profile.ImportReport rep=Profile.parseJsonImportReport(js.toString());
        check("full-config-capped",
            rep.profiles.size()==Profile.MAX_PARSE_PROFILES
            && rep.rejectedInvalid>=100);
        System.out.println("RESULT passed="+passed+" failed="+failed);
        if(failed>0) System.exit(1);
    }
}
