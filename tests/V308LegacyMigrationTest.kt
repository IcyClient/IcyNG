package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** vc30800 two-phase legacy migration: the encrypted copy is
 *  committed without deleting dataPlain, the commit result is
 *  checked, the persisted blob is read back from
 *  SharedPreferences and decrypt-verified against the exact
 *  original, and only then is dataPlain deleted in a separate
 *  checked commit. Any failure preserves the data and the
 *  degraded plaintext-legacy state. Static source checks only;
 *  this does not close any ledger item without a same-build
 *  real-phone test. Synthetic data only. */
object V308LegacyMigrationTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        val gradle = read("app/build.gradle")

        check("vc30800-versionname-304",
            gradle.contains("versionCode 33000")
                && gradle.contains("versionName '3.04'"))
        check("no-dataplain-write",
            !store.contains("putString(\"dataPlain"))
        check("two-phase-helper-exists",
            store.contains("migrateLegacyPlainTwoPhase(plainMig)")
                && store.contains("verifiedEncryptedCopy("))

        val start = store.indexOf(
            "private fun migrateLegacyPlainTwoPhase")
        val end = store.indexOf("private fun migrateIfNeeded", start)
        check("two-phase-helper-bounded", start >= 0 && end > start)
        val body = if (start >= 0 && end > start)
            store.substring(start, end) else ""
        val putEnc = body.indexOf("putString(\"dataEnc\"")
        val commit1 = body.indexOf("if (!(migEd)!!.commit())")
        val verify = body.indexOf("verifiedEncryptedCopy(")
        val removePlain = body.indexOf("remove(\"dataPlain\")")
        val commit2 = body.indexOf("(delEd)!!.commit()")
        check("encrypt-commit-verify-delete-order",
            putEnc >= 0 && commit1 > putEnc && verify > commit1
                && removePlain > verify && commit2 > removePlain)
        check("no-delete-in-encrypt-commit",
            removePlain > commit1)
        check("degraded-cleared-only-at-delete",
            body.indexOf("remove(\"degradedStatus\")") > verify)

        check("richer-plain-preservation-verified",
            store.contains("preserveRicherPlainVerified")
                && store.contains("deleteLegacyPlainVerified"))
        check("surviving-plain-not-masked-keystore",
            store.contains("contains(\"dataPlain\"))\n"
                + "                \"plaintext-legacy\""))
        check("migration-json-scope-fixed",
            store.contains("var json: String? = null")
                && store.contains("json = decrypt(getStr(\"dataEnc\""))

        println("V308LegacyMigrationTest: $passed PASS / $failed FAIL")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
