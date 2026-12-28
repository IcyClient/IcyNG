package com.ali.icyng;
import java.util.*;
public class V234Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    static Profile custom(String raw){
        Profile p=new Profile();p.protocol="custom";p.address="";p.port=0;p.name="c";
        p.params.put("rawConfig",raw);p.id=p.computeId();return p;
    }
    public static void main(String[] a){
        // Custom MITM/Serverless LAN private block (v2.33 audit)
        String base="\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"address\":\"example.com\",\"port\":443,\"id\":\"11111111-1111-1111-1111-111111111111\",\"encryption\":\"none\"}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}]";
        XrayConfig.Options o=new XrayConfig.Options();
        o.lanShare=true; o.proxyUser="u"; o.proxyPass="p"; o.iranBypass=true;
        String out=XrayConfig.build(custom("{"+base+",\"routing\":{\"rules\":[{\"inboundTag\":\"mixed-in\",\"ip\":[\"geoip:ir\"],\"outboundTag\":\"direct\"}]}}"),o);
        check("custom-lan-private-block", out.contains("\"geoip:private\""));
        check("custom-private-block-before-direct",
            out.indexOf("geoip:private")>=0
            && out.indexOf("geoip:private")<out.indexOf("geoip:ir"));
        check("custom-private-block-scoped-lan",
            out.contains("\"socks-lan\"") && out.contains("\"http-lan\""));
        check("custom-block-outbound-added",
            out.contains("\"tag\":\"block\"")
            && out.contains("\"protocol\":\"blackhole\""));
        check("custom-dns-rule-still-first",
            out.indexOf("\"dns-in\"")>=0
            && out.indexOf("\"dns-in\"")<out.indexOf("geoip:private"));
        // No LAN: loopback socks still blocked from private
        String out2=XrayConfig.build(custom("{"+base+"}"),new XrayConfig.Options());
        check("custom-loopback-private-block", out2.contains("\"geoip:private\""));
        // Import parse caps
        StringBuilder sb=new StringBuilder();
        for(int i=0;i<2500;i++)
            sb.append("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#x\n");
        check("parse-many-capped",
            Profile.parseMany(sb.toString()).size()==Profile.MAX_PARSE_PROFILES);
        char[] big=new char[Profile.MAX_IMPORT_CHARS+1];
        Arrays.fill(big,'a');
        check("parse-import-oversize-empty",
            Profile.parseImport(new String(big)).isEmpty());
        check("parse-many-oversize-empty",
            Profile.parseMany(new String(big)).isEmpty());
        check("json-import-oversize-empty",
            Profile.parseJsonImportReport(new String(big)).profiles.isEmpty());
        // JSON outbound cap
        StringBuilder js=new StringBuilder("{\"outbounds\":[");
        for(int i=0;i<2100;i++){
            if(i>0) js.append(',');
            js.append("{\"type\":\"vless\",\"tag\":\"t").append(i)
              .append("\",\"server\":\"example.com\",\"server_port\":443,\"uuid\":\"11111111-1111-1111-1111-111111111111\",\"tls\":{\"enabled\":true}}");
        }
        js.append("]}");
        Profile.ImportReport rep=Profile.parseJsonImportReport(js.toString());
        check("json-profiles-capped",
            rep.profiles.size()==Profile.MAX_PARSE_PROFILES
            && rep.rejectedInvalid>=100);
        System.out.println("RESULT passed="+passed+" failed="+failed);
        if(failed>0) System.exit(1);
    }
}
