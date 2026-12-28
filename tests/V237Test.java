package com.ali.icyng;
import java.util.*;
public class V237Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    public static void main(String[] a){
        String uuid="11111111-1111-1111-1111-111111111111";
        // Delimiter collision: a=x|b=y vs a=x&b=y must differ now,
        // and must have collided under the legacy formula.
        Profile p1=Profile.parse("vless://"+uuid+"@example.com:443?security=tls&a=x%7Cb%3Dy#one");
        Profile p2=Profile.parse("vless://"+uuid+"@example.com:443?security=tls&a=x&b=y#two");
        check("parse-both", p1!=null && p2!=null);
        if(p1!=null && p2!=null){
            check("legacy-collided", p1.computeLegacyId().equals(p2.computeLegacyId()));
            check("id-no-collision", !p1.id.equals(p2.id));
        }
        // Alias identity: insecure spellings + explicit defaults
        Profile q1=Profile.parse("vless://"+uuid+"@example.com:443?security=tls&sni=Example.COM&insecure=1#q1");
        Profile q2=Profile.parse("vless://"+uuid.toUpperCase()+"@EXAMPLE.com:443?type=tcp&security=TLS&serverName=example.com&allowInsecure=true&encryption=none#q2");
        check("alias-same-id", q1!=null && q2!=null && q1.id.equals(q2.id));
        // pin alias
        String pin="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        Profile r1=Profile.parse("vless://"+uuid+"@example.com:443?security=tls&pcs="+pin+"#r1");
        Profile r2=Profile.parse("vless://"+uuid+"@example.com:443?security=tls&pinSHA256="+pin+"#r2");
        check("pin-alias-same-id", r1!=null && r2!=null && r1.id.equals(r2.id));
        // Empty param == absent
        Profile e1=Profile.parse("vless://"+uuid+"@example.com:443?security=tls&flow=#e1");
        Profile e2=Profile.parse("vless://"+uuid+"@example.com:443?security=tls#e2");
        check("empty-param-same-id", e1!=null && e2!=null && e1.id.equals(e2.id));
        // Different credential still differs
        Profile d1=Profile.parse("trojan://pass1@example.com:443#d1");
        Profile d2=Profile.parse("trojan://pass2@example.com:443#d2");
        check("cred-differs", d1!=null && d2!=null && !d1.id.equals(d2.id));
        // Trojan explicit tls == default
        Profile t1=Profile.parse("trojan://pass1@example.com:443?security=tls#t1");
        check("trojan-default-tls-same", d1!=null && t1!=null && d1.id.equals(t1.id));
        // Decode migration: selected + favoriteIds legacy -> new
        if(p2!=null){
            StoreData.Data d=new StoreData.Data();
            d.profiles.add(p2);
            d.selectedId=p2.computeLegacyId();
            d.settings.put("favoriteIds","s:"+p2.computeLegacyId());
            String json=StoreData.encode(d);
            StoreData.Data back=StoreData.decode(json);
            check("decode-selected-remapped",
                back.profiles.size()==1 && back.selectedId.equals(back.profiles.get(0).id));
            check("decode-favorite-remapped",
                ("s:"+back.profiles.get(0).id).equals(back.settings.get("favoriteIds")));
        }
        System.out.println("V237Test: "+passed+" passed, "+failed+" failed");
        if(failed>0) System.exit(1);
    }
}
