package com.ali.icyng;
public class V259Test {
    static int passed = 0, failed = 0;
    static void check(String n, boolean c) {
        if (c) { passed++; System.out.println("PASS " + n); }
        else { failed++; System.out.println("FAIL " + n); }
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
        // Two-hop scan fills both hops (no deadlock).
        AetherEditor.Fields f = new AetherEditor.Fields();
        f.protocol = "mim";
        check("twohop-scan-applies",
            AetherEditor.applyScannedEndpoint(f, "192.0.2.1:443", 50, "mim"));
        check("twohop-both-set",
            "192.0.2.1:443".equals(f.outerHop)
            && "192.0.2.1:443".equals(f.innerHop));
        // Existing inner kept.
        AetherEditor.Fields g = new AetherEditor.Fields();
        g.protocol = "gool"; g.innerHop = "198.51.100.2:443";
        AetherEditor.applyScannedEndpoint(g, "192.0.2.9:443", 40, "gool");
        check("twohop-inner-kept", "198.51.100.2:443".equals(g.innerHop));
        // Protocol changed mid-scan: result rejected.
        AetherEditor.Fields h = new AetherEditor.Fields();
        h.protocol = "wg";
        check("scan-protocol-mismatch-rejected",
            !AetherEditor.applyScannedEndpoint(h, "192.0.2.1:443", 50, "masque"));
        check("scan-mismatch-no-write", h.address == null || h.address.isEmpty());
        // Host header IPv6 brackets.
        check("host-v6-bracket", "[2001:db8::1]".equals(Health.hostHeader("2001:db8::1")));
        check("host-v4-plain", "192.0.2.1".equals(Health.hostHeader("192.0.2.1")));
        check("host-name-plain", "example.org".equals(Health.hostHeader("example.org")));
        check("host-already-bracket", "[::1]".equals(Health.hostHeader("[::1]")));
        String main = read("MainActivity.java");
        check("pending-prerelease-cleared",
            main.contains("!store.getBool(\"updatePrerelease\", false)"));
        check("scan-protocol-captured",
            main.contains("scanFields.protocol"));
        String boot = read("BootReceiver.java");
        check("wasconnected-expiry", boot.contains("3600_000L"));
        String manifest = "";
        for (String base : new String[]{".", "source",
                System.getProperty("user.home")
                    + "/workspace/projects/icyng/source"}) {
            java.io.File mf = new java.io.File(base
                + "/app/src/main/AndroidManifest.xml");
            if (mf.exists()) manifest = new String(
                java.nio.file.Files.readAllBytes(mf.toPath()), "UTF-8");
        }
        check("single-top", manifest.contains("launchMode=\"singleTop\""));
        System.out.println("V259Test " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
