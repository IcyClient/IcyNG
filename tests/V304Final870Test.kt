package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Final870 (qa ali pc): old readable dataPlainBackup cleanup,
 *  identity-based shrink guard, 16KB packaging honesty.
 *  Synthetic data only. */
object V304Final870Test {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)
    private fun vless(host: String, name: String): Profile =
        Profile.parse(
            "vless://11111111-2222-3333-4444-555555555555@" + host
                + ":443?security=tls&sni=" + host + "#" + name)!!
    private fun owned(sub: Subscription, n: Int): ArrayList<Profile?> {
        val out = ArrayList<Profile?>()
        for (i in 0 until n) {
            val p = vless("h$i.example.com", "p$i")
            p.subscriptionId = sub.id; p.manual = false
            out.add(p)
        }
        return out
    }

    @JvmStatic fun main(a: Array<String?>?) {
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")

        // 1) Old dataPlainBackup: encrypted migration only,
        // never written readable, same-commit scrub, key-loss
        // guard + snapshot exclusion + delete-all scrub.
        check("final870-dataplainbackup-no-write",
            !store.contains("putString(\"dataPlainBackup\"")
                && !store.contains("putString(\"dataPlain"))
        check("final870-dataplainbackup-migrates-encrypted",
            store.contains(
                "arrayOf(\"dataPlainBackup\", \"dataPlainBackupLegacyEnc\")"))
        check("final870-dataplainbackup-key-guard",
            store.contains("contains(\"dataPlainBackupLegacyEnc\")"))
        check("final870-dataplainbackup-snapshot-excluded",
            !StoreData.snapshotKeyAllowed("dataPlainBackup")
                && !StoreData.snapshotKeyAllowed("dataPlainBackupLegacyEnc"))
        check("final870-dataplainbackup-deleteall-scrub",
            store.contains("remove(\"dataPlainBackup\")")
                && store.contains("remove(\"dataPlainBackupLegacyEnc\")"))

        // 2) Identity shrink guard.
        val sub = Subscription("https://sub.example.com/link")
        // Same-size swap: keep 5, drop 5, pad 5 new -> guarded,
        // owned kept (removed == 0).
        val swap = ArrayList<Profile?>()
        for (i in 0 until 5) swap.add(vless("h$i.example.com", "p$i"))
        for (i in 0 until 5) swap.add(vless("n$i.example.com", "n$i"))
        val rSwap = Subscription.merge(owned(sub, 10), sub, swap, "")!!
        check("final870-shrink-samesize-swap-guarded", rSwap.shrinkGuarded)
        check("final870-shrink-samesize-swap-keeps-owned",
            rSwap.removed == 0 && rSwap.profiles!!.size >= 10)
        // Grow-with-drop: keep 4, drop 6, add 10 new (14 total).
        val grow = ArrayList<Profile?>()
        for (i in 0 until 4) grow.add(vless("h$i.example.com", "p$i"))
        for (i in 0 until 10) grow.add(vless("g$i.example.com", "g$i"))
        val rGrow = Subscription.merge(owned(sub, 10), sub, grow, "")!!
        check("final870-shrink-grow-with-drop-guarded", rGrow.shrinkGuarded)
        check("final870-shrink-grow-with-drop-keeps-owned",
            rGrow.removed == 0)
        // Normal add/edit: keep all 10, add 2 -> not guarded.
        val add = ArrayList<Profile?>()
        for (i in 0 until 10) add.add(vless("h$i.example.com", "p$i"))
        add.add(vless("x0.example.com", "x0"))
        add.add(vless("x1.example.com", "x1"))
        val rAdd = Subscription.merge(owned(sub, 10), sub, add, "")!!
        check("final870-shrink-normal-add-allowed",
            !rAdd.shrinkGuarded && rAdd.added == 2 && rAdd.removed == 0)
        // Gradual legitimate deletion 8 of 10 still works.
        val legit = ArrayList<Profile?>()
        for (i in 0 until 8) legit.add(vless("h$i.example.com", "p$i"))
        val rLegit = Subscription.merge(owned(sub, 10), sub, legit, "")!!
        check("final870-shrink-gradual-delete-allowed",
            !rLegit.shrinkGuarded && rLegit.removed == 2)
        // Explicit user deletion (healthy load, direct save,
        // never through subscription merge) is allowed.
        val existing = StoreData.Data()
        existing.profiles = owned(sub, 10)
        val afterDelete = StoreData.Data()
        afterDelete.profiles = owned(sub, 5)
        check("final870-explicit-delete-allowed",
            !StoreData.saveWouldWipe(existing, afterDelete, false))

        // 3) 16KB: engines exec from nativeLibraryDir, so
        // extractNativeLibs/legacy packaging must stay; APK is
        // zipalign -P 16 and the native gate fails closed.
        // bad=4 is prebuilt libpsiphon/libsingbox alignment,
        // not fixable by repackaging.
        val gradle = read("app/build.gradle")
        val manifest = read("app/src/main/AndroidManifest.xml")
        val buildManual = read("build-manual.sh")
        val checkNative = read("tools/check-native.py")
        check("final870-16kb-exec-packaging-kept",
            gradle.contains("useLegacyPackaging true")
                && manifest.contains("android:extractNativeLibs=\"true\""))
        check("final870-16kb-zipalign-p16",
            buildManual.contains("zipalign\" -f -P 16"))
        check("final870-16kb-gate-fails-closed",
            checkNative.contains("BELOW-16KB")
                && checkNative.contains("OPEN bad="))

        println("V304Final870Test passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
