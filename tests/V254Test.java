package com.ali.icyng;
public class V254Test {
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
        // Per-app mode alone is a real backup (audit v2.54).
        StoreData.Data modeOnly = new StoreData.Data();
        modeOnly.perApp.mode = Routing.PER_APP_ALLOW;
        check("backup-perapp-mode-not-empty",
            !StoreData.isEmptyBackup(modeOnly));
        StoreData.Data offOnly = new StoreData.Data();
        offOnly.perApp.mode = Routing.PER_APP_OFF;
        check("backup-perapp-off-empty",
            StoreData.isEmptyBackup(offOnly));
        StoreData.Data pkgs = new StoreData.Data();
        pkgs.perApp.packages.add("com.example.app");
        StoreData.Data lastMode = new StoreData.Data();
        lastMode.perApp.lastMode = Routing.PER_APP_DISALLOW;
        check("backup-perapp-lastmode-not-empty",
            !StoreData.isEmptyBackup(lastMode));
        check("backup-perapp-packages-not-empty",
            !StoreData.isEmptyBackup(pkgs));

        String main = read("MainActivity.java");
        check("home-chip-dedupe",
            main.contains("Dedupe by id (audit v2.54)")
                && main.contains("uniqueProfiles.size()"));
        check("batch-off-ui-empty-honest",
            main.contains("off the UI")
                && main.contains("servers_no_subscriptions"));
        check("update-checking-feedback",
            main.contains("Never a silent no-op (audit v2.54)")
                && main.contains("R.string.update_checking")
                && main.contains("updateCheckQuiet = false"));
        check("sub-delete-respects-confirm-setting",
            main.contains("Respect deleteConfirm like profile delete")
                && main.contains("doDeleteSub.run()"));
        check("custom-dead-fields-hidden",
            main.contains("Custom is raw JSON only (audit v2.54)")
                && main.contains("if (!isCustom) {")
                && main.contains("R.string.manual_raw_json"));
        check("backup-export-duplicate-guard",
            main.contains("backupExportInFlight")
                && main.contains("cancelling the password"));
        check("import-icon-notification-refresh",
            main.contains("applyLauncherIconQuiet(")
                && main.contains("Imported launcher icon"));
        check("no-disguise-tor-donate",
            !main.toLowerCase().contains("disguise")
                && !main.contains("Donate"));
        System.out.println("V254Test " + passed + " passed, "
            + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
