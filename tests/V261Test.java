package com.ali.icyng;
public class V261Test {
    static int passed = 0, failed = 0;
    static void check(String n, boolean c) {
        if (c) { passed++; System.out.println("PASS " + n); }
        else { failed++; System.out.println("FAIL " + n); }
    }
    static String res(String path) throws Exception {
        for (String base : new String[]{".", "source",
                System.getProperty("user.home")
                    + "/workspace/projects/icyng/source"}) {
            java.io.File f = new java.io.File(base + path);
            if (f.exists()) return new String(
                java.nio.file.Files.readAllBytes(f.toPath()), "UTF-8");
        }
        return "";
    }
    public static void main(String[] a) throws Exception {
        for (String loc : new String[]{"values", "values-fa"}) {
            String s = res("/app/src/main/res/" + loc + "/strings.xml");
            check(loc + "-notif-disconnect",
                s.contains("<string name=\"notif_stop\">Disconnect</string>"));
            check(loc + "-notif-restart",
                s.contains("<string name=\"notif_restart\">Restart</string>"));
            check(loc + "-notif-connected",
                s.contains("IcyNG — Connected"));
            check(loc + "-notif-connecting-short",
                s.contains("IcyNG — Connecting…"));
            check(loc + "-notif-proxy-direct",
                s.contains(">Proxy<") && s.contains(">Direct<"));
        }
        System.out.println("V261Test " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
