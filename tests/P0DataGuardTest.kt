package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** P0 category 1 (v3.04 vc30600): subscription shrink-guard
 *  duplicate/collision bypass, allowInsecure consent
 *  resurrection after delete + re-import, and settings
 *  snapshot resurrecting a deleted key. */
object P0DataGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    private fun owned(n: Int, start: Int = 0): ArrayList<Profile?> {
        val out = ArrayList<Profile?>()
        for (i in start until start + n) {
            val pr = Profile.parse(
                "vless://11111111-1111-4111-8111-11111111111" + (i % 10)
                    + "@h" + i + ".example.com:443#n" + i)!!
            pr.subscriptionId = "s1"; pr.manual = false
            out.add(pr)
        }
        return out
    }
    private fun sub(): Subscription {
        val s = Subscription(); s.id = "s1"
        s.url = "https://example.com/sub"
        return s
    }

    @JvmStatic fun main(a: Array<String?>?) {
        // Duplicate padding: 2 unique fresh profiles repeated
        // to raw size 10 must not pass the guard for 10 owned.
        run {
            val cur = owned(10)
            val fresh = ArrayList<Profile?>()
            repeat(5) {
                fresh.add(cur[0]!!.copy()); fresh.add(cur[1]!!.copy())
            }
            val mr = Subscription.merge(cur, sub(), fresh, cur[0]!!.id, false)!!
            check("shrink-duplicate-padding-guarded",
                mr.shrinkGuarded && mr.removed == 0
                    && mr.profiles!!.size == 10)
        }
        // Collision padding: fresh ids colliding with manual
        // profiles are dropped in merge, so they must not count
        // toward the guard either.
        run {
            val cur = owned(10)
            val manual = ArrayList<Profile?>()
            for (i in 0 until 8) {
                val pr = Profile.parse(
                    "vless://22222222-2222-4222-8222-22222222222" + i
                        + "@m" + i + ".example.com:443#m" + i)!!
                pr.manual = true
                manual.add(pr); cur.add(pr)
            }
            val fresh = ArrayList<Profile?>()
            fresh.add(cur[0]!!.copy()); fresh.add(cur[1]!!.copy())
            for (m in manual) fresh.add(m!!.copy())
            val mr = Subscription.merge(cur, sub(), fresh, cur[0]!!.id, false)!!
            check("shrink-collision-padding-guarded",
                mr.shrinkGuarded && mr.removed == 0
                    && mr.profiles!!.size == 18)
        }
        // Gradual legitimate deletion still works.
        run {
            val cur = owned(10)
            val fresh = ArrayList<Profile?>()
            for (i in 0 until 8) fresh.add(cur[i]!!.copy())
            val mr = Subscription.merge(cur, sub(), fresh, cur[0]!!.id, false)!!
            check("shrink-gradual-deletion-works",
                !mr.shrinkGuarded && mr.removed == 2)
        }
        // Owned duplicates do not inflate the denominator:
        // 8 unique owned (16 rows), 5 unique fresh is not a
        // severe drop.
        run {
            val cur = owned(8)
            val dup = ArrayList<Profile?>(cur)
            for (p in cur) dup.add(p!!.copy())
            val fresh = ArrayList<Profile?>()
            for (i in 0 until 5) fresh.add(cur[i]!!.copy())
            val mr = Subscription.merge(dup, sub(), fresh, cur[0]!!.id, false)!!
            check("shrink-owned-duplicates-not-inflated",
                !mr.shrinkGuarded && mr.removed == 3)
        }

        // allowInsecure consent: only keys whose profile is gone
        // are stale; surviving consent and unrelated keys stay.
        run {
            val keys = listOf<String?>(
                "allowInsecureProfile:alive", "allowInsecureProfile:gone",
                "allowInsecureProfile:", "theme", null, "dataEnc")
            val stale = StoreData.staleAllowInsecureKeys(keys, listOf("alive"))
            check("allowinsecure-stale-keys",
                stale == listOf("allowInsecureProfile:gone",
                    "allowInsecureProfile:"))
            check("allowinsecure-none-stale",
                StoreData.staleAllowInsecureKeys(keys,
                    listOf("alive", "gone", "")).isEmpty())
            check("allowinsecure-null-safe",
                StoreData.staleAllowInsecureKeys(null, null).isEmpty())
            val store = read("app/src/main/java/com/ali/icyng/Store.kt")
            val main = read(
                "app/src/main/java/com/ali/icyng/MainActivity.kt")
            // Canonical precision: consent cleared only for
            // actually-deleted ids, only after successful save,
            // in all delete paths; no broad save prune.
            // vc312 delta: delete paths consolidated into
            // clearConsent309 helper. vc330 tables 31/33:
            // consent+pin+endpoint keys are REMOVED (never a
            // dead false) at exactly 6 precise direct sites --
            // the helper, auto-removed ids, servers cleanup
            // really-removed ids, single delete, edit
            // id/endpoint change, and the pin-reset action --
            // each only for actually affected ids after the
            // save succeeded. Any extra/broad site fails here.
            check("allowinsecure-precise-clear-wired",
                store.contains("clearAllowInsecureConsent")
                    && !store.contains("pruneStaleAllowInsecure(ids304)")
                    && main.contains("clearConsent309(confirmedIds)")
                    && main.contains("clearConsent309(removedConsentIds)")
                    && main.contains("clearConsent309(ownedIds309)")
                    && main.contains("clearAllowInsecureConsent(ids)")
                    && main.contains(
                        "clearAllowInsecureConsent(listOf(id))")
                    && main.contains(
                        "clearAllowInsecureConsent(removedConsentIds)")
                    && main.contains(
                        "clearAllowInsecureConsent(listOf((p)!!.id))")
                    && main.contains(
                        "listOf((existing)!!.id, (saved)!!.id)")
                    && main.contains("listOf((target)!!.id)")
                    && main.split("clearAllowInsecureConsent").size == 7
                    && main.contains("ok304 && (deleted304)!![0]"))
        }

        // Snapshot: an authoritative main (schema + blob) that
        // is smaller only because a key was deleted must not
        // have that key restored, and the snapshot follows it.
        run {
            val bak = HashMap<String?, Any?>()
            for (i in 0 until 20) bak["setting$i"] = "x"
            val main = HashMap<String?, Any?>()
            for (i in 0 until 19) main["setting$i"] = "x"
            main["schemaVersion"] = 2
            main["dataEnc"] = "blob"
            check("snapshot-deleted-key-not-restored",
                !StoreData.shouldRestoreSettings(main, bak)
                    && StoreData.snapshotShouldReplace(main, bak))
            // A reset/partial main still restores from the
            // snapshot and must not overwrite it.
            val reset = HashMap<String?, Any?>()
            reset["theme"] = "dark"
            check("snapshot-reset-main-restores",
                StoreData.shouldRestoreSettings(reset, bak)
                    && !StoreData.snapshotShouldReplace(reset, bak))
            // Schema alone without a blob is not authoritative.
            val noBlob = HashMap<String?, Any?>(main)
            noBlob.remove("dataEnc")
            check("snapshot-no-blob-not-authoritative",
                !StoreData.snapshotMainAuthoritative(noBlob))
            val store = read("app/src/main/java/com/ali/icyng/Store.kt")
            check("snapshot-map-decision-wired",
                store.contains("snapshotShouldReplace(all,"))
        }

        println("P0DataGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
