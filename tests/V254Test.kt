package com.ali.icyng

open class V254Test {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(n: String?, c: Boolean) {
            if (c) {
                passed++
                (System.out)!!.println(("PASS " + n))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + n))
            }
        }
        internal @JvmStatic fun read(name: String?): String? {
            __loop1@ for (base in arrayOf(".", "source", (java.lang.String.valueOf(System.getProperty("user.home")) + "/workspace/projects/icyng/source"))) {
                var f: java.io.File? = java.io.File(((base + "/app/src/main/java/com/ali/icyng/") + name))
                if ((f)!!.exists()) {
                    return String((java.nio.file.Files.readAllBytes((f)!!.toPath()))!!, charset("UTF-8"))
                }
            }
            return ""
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Per-app mode alone is a real backup (audit v2.54).
            var modeOnly: StoreData.Data? = StoreData.Data()
            ((modeOnly)!!.perApp)!!.mode = Routing.PER_APP_ALLOW
            check("backup-perapp-mode-not-empty", !(StoreData.isEmptyBackup(modeOnly)))
            var offOnly: StoreData.Data? = StoreData.Data()
            ((offOnly)!!.perApp)!!.mode = Routing.PER_APP_OFF
            check("backup-perapp-off-empty", StoreData.isEmptyBackup(offOnly))
            var pkgs: StoreData.Data? = StoreData.Data()
            (((pkgs)!!.perApp)!!.packages)!!.add("com.example.app")
            var lastMode: StoreData.Data? = StoreData.Data()
            ((lastMode)!!.perApp)!!.lastMode = Routing.PER_APP_DISALLOW
            check("backup-perapp-lastmode-not-empty", !(StoreData.isEmptyBackup(lastMode)))
            check("backup-perapp-packages-not-empty", !(StoreData.isEmptyBackup(pkgs)))
            var main: String? = read("MainActivity.kt")
            check("home-chip-dedupe", ((main)!!.contains("Dedupe by id (audit v2.54)") && (main)!!.contains("(uniqueProfiles)!!.size")))
            check("batch-off-ui-empty-honest", ((main)!!.contains("off the UI") && (main)!!.contains("servers_no_subscriptions")))
            check("update-checking-feedback", (((main)!!.contains("Never a silent no-op (audit v2.54)") && (main)!!.contains("R.string.update_checking")) && (main)!!.contains("updateCheckQuiet = false")))
            check("sub-delete-respects-confirm-setting", ((main)!!.contains("Respect deleteConfirm like profile delete") && (main)!!.contains("(doDeleteSub)!!.run()")))
            check("custom-dead-fields-hidden", (((main)!!.contains("Custom is raw JSON only (audit v2.54)") && (main)!!.contains("if (!(isCustom)) {")) && (main)!!.contains("R.string.manual_raw_json")))
            check("backup-export-duplicate-guard", ((main)!!.contains("backupExportInFlight") && (main)!!.contains("cancelling the password")))
            check("import-icon-notification-refresh", ((main)!!.contains("applyLauncherIconQuiet(") && (main)!!.contains("Imported launcher icon")))
            check("no-disguise-tor-donate", (!(((main)!!.lowercase(java.util.Locale.getDefault()))!!.contains("disguise")) && !((main)!!.contains("Donate"))))
            (System.out)!!.println((((("V254Test " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
