package com.ali.icyng;
public class V258Test {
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
        // Health/retry: default never auto-disconnects.
        check("retry-default-never-gives-up",
            Health.decide(999, 3, true) == Health.Decision.RECONNECT_SAME);
        check("retry-explicit-off-bounded",
            Health.decide(4, 3, false) == Health.Decision.GIVE_UP);
        check("retry-explicit-off-within-budget",
            Health.decide(3, 3, false) == Health.Decision.RECONNECT_SAME);
        check("retry-off-zero-budget",
            Health.decide(1, 0, false) == Health.Decision.GIVE_UP);
        check("backoff-capped", Health.backoffMs(1000) == 60000L);
        check("backoff-negative", Health.backoffMs(-5) == 2000L);
        // Non-session toggles never restart healthy VPN.
        for (String k : new String[]{"connectAfterBoot","exitIpAuto",
                "autoSort","autoReconnect","updatePrerelease",
                "dynamicColor","twoColumn","notifSpeed"})
            check("nonsession-" + k, Health.nonSessionToggle(k));
        for (String k : new String[]{"ipv6","killSwitch","sniffing",
                "lanShare","iranBypass", null})
            check("session-" + k, !Health.nonSessionToggle(k));
        // Exit country: any 2-letter preserved (IR not rejected).
        AetherEditor.Fields f = new AetherEditor.Fields();
        f.exitCountry = "IR";
        check("exit-country-ir-ok",
            !AetherEditor.validate(f).contains("exit-country"));
        f.exitCountry = "IRN";
        check("exit-country-3letter-rejected",
            AetherEditor.validate(f).contains("exit-country"));
        f.exitCountry = "";
        check("exit-country-empty-ok",
            !AetherEditor.validate(f).contains("exit-country"));
        // Source guards.
        String main = read("MainActivity.java");
        check("dialog-stack", main.contains("sheetStack"));
        check("scan-cancel-only-last-sheet",
            main.contains("sheetStack.isEmpty() && AetherEngine.SCAN_ACTIVE"));
        check("toast-app-context",
            main.contains("Toast.makeText(getApplicationContext(),")
            && !main.contains("Toast.makeText(this,"));
        check("collapsed-no-rows", main.contains("if (isCollapsed) break;"));
        check("widget-refresh-select",
            main.contains("store.setSelectedId(p.id);\n            IcyWidgetProvider.refreshAll(this);"));
        check("aether-save-reconnect",
            main.contains("reconnectAfterSettings(saved.id);"));
        check("manual-preserve-invisible",
            main.contains(": init.mux") && main.contains(": init.dialMode"));
        check("no-dead-psiphon-switch",
            main.contains("psiBundled.setEnabled(false)"));
        String svc = read("IcyVpnService.java");
        check("backoff-sliced", svc.contains("Math.min(left, 100L)"));
        check("retry-rereads-settings",
            svc.contains("Settings changed during retry"));
        check("failures-capped", svc.contains("failures < 100000"));
        // No --scan arg on normal connect (owner v2.58).
        Profile ap = new Profile();
        ap.protocol = "aether";
        ap.params.put("protocol", "wg");
        ap.params.put("scan", "turbo");
        ap.params.put("peer", "192.0.2.1:2408");
        check("normal-connect-no-scan-arg",
            !AetherEngine.buildArgs(ap, "/tmp", "/tmp").contains("--scan"));
        ap.manualScan = true;
        check("manual-scan-arg-allowed",
            AetherEngine.buildArgs(ap, "/tmp", "/tmp").contains("--scan"));
        Profile pp = new Profile();
        pp.protocol = "psiphon";
        pp.params.put("scan", "turbo");
        check("psiphon-normal-no-scan-arg",
            !AetherEngine.buildArgs(pp, "/tmp", "/tmp").contains("--scan"));
        System.out.println("V258Test " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
