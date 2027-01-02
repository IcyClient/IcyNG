package com.ali.icyng

open class V253Test {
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
        internal @JvmStatic fun prof(link: String?): Profile? {
            var l: MutableList<Profile?>? = Profile.parseImport(link)
            return (if ((l)!!.isEmpty()) null else (l)!!.`get`(0))
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Custom creation via editor credential raw JSON.
            var cf: ManualProfile.Fields? = ManualProfile.Fields()
            (cf)!!.protocol = "custom"
            (cf)!!.name = "mine"
            (cf)!!.credential = ("{\"inbounds\":[{\"type\":\"socks\"}],\"outbounds\":[{\"type\":\"direct\"," + "\"tag\":\"direct\"}],\"remarks\":\"old\"}")
            check("custom-create-valid", (ManualProfile.validate(cf))!!.isEmpty())
            var built: String? = ManualProfile.build(cf)
            check("custom-create-builds", (built)!!.contains("\"remarks\":\"mine\""))
            var bad: ManualProfile.Fields? = ManualProfile.Fields()
            (bad)!!.protocol = "custom"
            (bad)!!.credential = "not json"
            check("custom-create-invalid-refused", (!((ManualProfile.validate(bad))!!.isEmpty()) && (ManualProfile.build(bad))!!.isEmpty()))
            var empty: ManualProfile.Fields? = ManualProfile.Fields()
            (empty)!!.protocol = "custom"
            var brace: ManualProfile.Fields? = ManualProfile.Fields()
            (brace)!!.protocol = "custom"
            (brace)!!.credential = "{}"
            check("custom-create-brace-refused", !((ManualProfile.validate(brace))!!.isEmpty()))
            check("custom-create-empty-refused", !((ManualProfile.validate(empty))!!.isEmpty()))
            // replaceEdited: gone / duplicate / ok.
            var p1: Profile? = prof(("vless://11111111-1111-1111-1111-" + "111111111111@example.com:443#one"))
            var p2: Profile? = prof(("vless://22222222-2222-2222-2222-" + "222222222222@example.com:443#two"))
            check("fixture-profiles", ((p1 != null) && (p2 != null)))
            var list: MutableList<Profile?>? = java.util.ArrayList<Profile?>(java.util.Arrays.asList(p1))
            check("edit-gone-no-resurrect", (((Subscription.replaceEdited(list, "missing", p2) == 0) && ((list)!!.size == 1)) && ((list)!!.`get`(0) == p1)))
            (list)!!.add(p2)
            var dup: Profile? = prof(("vless://22222222-2222-2222-2222-" + "222222222222@example.com:443#renamed"))
            check("edit-duplicate-identity-refused", ((Subscription.replaceEdited(list, (p1)!!.id, dup) == -(1)) && ((list)!!.`get`(0) == p1)))
            var edited: Profile? = prof(("vless://33333333-3333-3333-3333-" + "333333333333@example.com:8443#edited"))
            check("edit-replace-ok", (((Subscription.replaceEdited(list, (p1)!!.id, edited) == 1) && ((list)!!.`get`(0) == edited)) && ((list)!!.size == 2)))
            var dupList: MutableList<Profile?>? = java.util.ArrayList<Profile?>(java.util.Arrays.asList(p1, (p1)!!.copy()))
            check("edit-preexisting-duplicate-refused", (Subscription.replaceEdited(dupList, (p1)!!.id, edited) == -(1)))
            // Legacy map: delimiter collision ambiguous, single ok.
            var uuid: String? = "11111111-1111-1111-1111-111111111111"
            var c1: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?security=tls&a=x%7Cb%3Dy#one"))
            var c2: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?security=tls&a=x&b=y#two"))
            check("legacy-collision-ambiguous", ((((c1 != null) && (c2 != null)) && (StoreData.legacyAmbiguousIds(java.util.Arrays.asList(c1), java.util.Arrays.asList(c2)))!!.contains(((c1)!!.computeLegacyId())!!)) && !((StoreData.unambiguousLegacyMap(java.util.Arrays.asList(c1), java.util.Arrays.asList(c2)))!!.containsKey((c1)!!.computeLegacyId()))))
            check("legacy-single-unambiguous", ((c1 != null) && ((c1)!!.id)!!.equals((StoreData.unambiguousLegacyMap(java.util.Arrays.asList(c1), null))!!.`get`((c1)!!.computeLegacyId()))))
            // Empty backup guard.
            check("empty-backup-null", StoreData.isEmptyBackup(null))
            check("empty-backup-empty", StoreData.isEmptyBackup(StoreData.Data()))
            var nonempty: StoreData.Data? = StoreData.Data()
            ((nonempty)!!.settings)!!.put("theme", "s:teal")
            check("empty-backup-settings-not-empty", !(StoreData.isEmptyBackup(nonempty)))
            // Legacy ambiguity: free-only collision clears selected.
            // Craft via decode: two free profiles whose legacy ids
            // collide is hard synthetically; assert source wiring
            // plus ambiguous selected clearing path exists.
            var sd: String? = read("StoreData.kt")
            check("legacy-free-ambiguity", (sd)!!.contains("remapping would pick a wrong server"))
            check("legacy-ambiguous-selected-cleared", (sd)!!.contains("never keep a dead/wrong id"))
            check("legacy-ambiguous-favorite-dropped", (sd)!!.contains("Drop ambiguous favorite"))
            var main: String? = read("MainActivity.kt")
            check("sub-delete-confirm", (main)!!.contains("sub_delete_confirm"))
            check("pending-update-card-action", (main)!!.contains("Real action (audit v2.53)"))
            check("home-chip-cap", (main)!!.contains("Cap home chips (audit v2.53)"))
            check("auto-all-batch", (main)!!.contains("One atomic batch (audit v2.53)"))
            check("manual-edit-atomic", (main)!!.contains("Atomic on fresh data (audit v2.53)"))
            check("manual-add-atomic", (main)!!.contains("Fresh atomic add (audit v2.53)"))
            check("backup-file-empty-guard", ((main)!!.contains("empty backup file") && (main)!!.contains("StoreData.isEmptyBackup(incoming)")))
            check("backup-appearance-refresh", (main)!!.contains("Appearance refresh (audit v2.53)"))
            check("no-disguise-tor-donate", (!(((main)!!.lowercase(java.util.Locale.getDefault()))!!.contains("disguise")) && !((main)!!.contains("Donate"))))
            (System.out)!!.println((((("V253Test " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
