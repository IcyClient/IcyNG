package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: ali pc audit on vc32300 found a stray line at
 *  Store.kt:523, a Kotlin compile error. Full Android-source
 *  compile (kotlinc against android.jar, generated R, libv2ray
 *  stub) then found the same transplanted-line class at
 *  Store.kt:454 and Store.kt:1159-1161 and MainActivity.kt:8667-8669,
 *  plus nullable-iteration and nullable-argument errors in
 *  MainActivity. The JVM suite never compiled Store.kt or
 *  MainActivity.kt (Android-only sources outside the PURE list in
 *  tests/run-tests.sh), so it stayed green. These checks pin the
 *  exact stray lines out and the corrected forms in; the real
 *  proof remains compiling the Android sources. */
object AndroidCompileGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val store = read(
            "app/src/main/java/com/ali/icyng/Store.kt")
        val main = read(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")

        // The signature is contiguous again: no stray statement
        // between the parameter list lines.
        check("store-preserve-signature-contiguous",
            store.contains(
                "private fun preserveCorruptGenerations(" +
                    "keys: Array<String>,\n" +
                    "            raw: String?): Boolean {"))
        // The stray PREV_KEY probe appears exactly once, inside
        // anyGenerationBlob, not transplanted into the signature.
        check("store-prevkey-probe-once",
            store.split(
                "if ((getStr(StoreData.PREV_KEY, null) != null))" +
                    " return true").size - 1 == 1)
        // The stray editor remove appears exactly once, inside
        // clearBackupGenerations, not between the degraded-state
        // comment lines.
        check("store-prevkey-remove-once",
            store.split("(ed)!!.remove(StoreData.PREV_KEY)")
                .size - 1 == 1)
        check("store-degraded-comment-contiguous",
            store.contains(
                "// Degraded state is persistent (ali pc 9f92f720):" +
                    " a blocked\n" +
                    "    // save / process death must not forget it"))
        // No transplanted unified-prev-slot write in
        // migrateIfNeeded (ed295/prevEnc295 are out of scope there).
        check("store-no-transplanted-prev-write",
            !store.contains(
                "(ed295)!!.putString(StoreData.PREV_KEY, prevEnc295)"))
        // MainActivity: no transplanted stale-callback guard at the
        // top of speedTestSheet, nullable profiles iterated with
        // the non-null assertion used by the surrounding code, and
        // the nullable package name asserted for getApplicationIcon.
        check("main-no-transplanted-speed-guard",
            !main.contains(
                "if ((myGen != (speedGen)!![0])) return@__lam346"))
        check("main-profiles-nonnull-iteration",
            main.contains("for (pr0 in ((d)!!.profiles)!!)")
                && main.contains("for (pr1 in ((d)!!.profiles)!!)")
                && !main.contains("for (pr0 in (d)!!.profiles)")
                && !main.contains("for (pr1 in (d)!!.profiles)"))
        check("main-icon-pkg-nonnull",
            main.contains("getApplicationIcon(iconPkg!!)"))

        println("AndroidCompileGuardTest $passed passed, $failed failed")
        if (failed > 0) throw AssertionError("AndroidCompileGuardTest")
    }
}
