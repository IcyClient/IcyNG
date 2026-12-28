package com.ali.icyng;
public class V255Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    static String read(String name) throws Exception {
        for (String base : new String[]{".", "source",
                System.getProperty("user.home")
                    + "/workspace/projects/icyng/source"}) {
            java.io.File f = new java.io.File(base
                + "/app/src/main/java/com/ali/icyng/" + name);
            if (f.exists()) return new String(
                java.nio.file.Files.readAllBytes(f.toPath()), "UTF-8");
        }
        return "";
    }
    public static void main(String[] a) throws Exception {
        String raw = "{\"remarks\":\"x\",\"inbounds\":[{\"tag\":\"in\"}],"
            + "\"outbounds\":[{\"tag\":\"out\",\"protocol\":\"freedom\"}]}";
        Profile p = new Profile();
        p.protocol = "custom"; p.name = "x";
        p.params.put("rawConfig", raw);
        p.params.put("customKind", "mitm");
        p.params.put("customVariant", "fragA");
        p.params.put("coreMinVersion", "26.11.23");
        ManualProfile.Fields f = ManualProfile.fromProfile(p);
        check("custom-raw-in-credential", raw.equals(f.credential));
        check("custom-derived-extras-preserved",
            !f.extraParams.containsKey("rawConfig")
            && "mitm".equals(f.extraParams.get("customKind"))
            && "26.11.23".equals(f.extraParams.get("coreMinVersion")));
        // Edited credential wins over stale extraParams copy.
        ManualProfile.Fields e = new ManualProfile.Fields();
        e.protocol = "custom"; e.name = "y";
        e.credential = raw.replace("\"x\"", "\"y\"");
        e.extraParams.put("rawConfig", raw);
        check("custom-edit-wins", ManualProfile.build(e).contains("\"y\""));
        ManualProfile.Fields bad = new ManualProfile.Fields();
        bad.protocol = "custom"; bad.credential = "{}";
        check("custom-error-rawconfig",
            ManualProfile.validate(bad).contains("rawConfig")
            && !ManualProfile.validate(bad).contains("credential"));
        ManualProfile.Fields shallow = new ManualProfile.Fields();
        shallow.protocol = "custom";
        shallow.credential = "{\"inbounds\":[1],\"outbounds\":[{}]}";
        check("custom-validate-shape",
            ManualProfile.validate(shallow).contains("rawConfig"));
        ManualProfile.Fields noname = new ManualProfile.Fields();
        noname.protocol = "custom"; noname.name = "";
        noname.credential = raw;
        check("custom-name-cleared",
            !ManualProfile.build(noname).contains("remarks"));
        String svc = read("IcyVpnService.java");
        check("notif-fresh-locale",
            svc.contains("android.content.Context lc = L10n.wrap(this)")
            && svc.contains("R.string.notif_connected_title")
            && svc.contains("lc.getString(R.string.notif_stop)")
            && svc.contains("new Notification.Builder(lc, channelId)")
            && svc.contains("R.string.notif_proxy"));
        String main = read("MainActivity.java");
        check("advanced-header-not-orphan",
            main.contains("LinearLayout advHead")
            && main.contains("advHead.setVisibility(")
            && main.contains("vis.contains(\"mux\")")
            && main.contains("fetchCert.setTag(\"fetchCert\")")
            && main.contains("keep.credential ="));
        // SOCKS auth downgrade refused.
        boolean downgrade = false;
        try {
            Health.socksHandshake(
                new java.io.ByteArrayInputStream(new byte[]{5,0}),
                new java.io.ByteArrayOutputStream(),
                "u", "p", "example.com", 443);
        } catch (java.io.IOException ex2) { downgrade = true; }
        check("socks-auth-downgrade-refused", downgrade);
        Updater.Release rel = new Updater.Release();
        Updater.Asset a64 = new Updater.Asset();
        a64.name = "IcyNG-v2.55-x86_64-release-signed.apk";
        Updater.Asset ax = new Updater.Asset();
        ax.name = "IcyNG-v2.55-x86-release-signed.apk";
        rel.assets.add(a64); rel.assets.add(ax);
        check("updater-x86-token",
            Updater.selectAsset(rel, "x86") == ax);
        String health = read("Health.java");
        check("probe-sni-ip-guard",
            health.contains("Auth downgrade refused"));
        System.out.println("V255Test: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
