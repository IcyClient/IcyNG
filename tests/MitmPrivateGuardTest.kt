package com.ali.icyng

import java.io.File

/**
 * Post-final item 25 guard: the personal MITM CA private key
 * rests only as mycert.key.enc (AES-256-GCM under a
 * non-exportable Android KeyStore key). Generation stays an
 * explicit user click, legacy plaintext is migrated only on
 * explicit confirmation, and mycert.key plaintext exists only
 * materialized owner-only while the core runs.
 *
 * Source guard only: MitmCertStore needs Android KeyStore, so
 * this JVM test does not claim KeyStore, core or phone proof.
 * The MainActivity/IcyVpnService wiring checks are part of the
 * contract; until that wiring lands this test is expected to
 * fail on exactly those checks, never pass by omission.
 */
object MitmPrivateGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }
    private fun src(path: String): String =
        try { File(path).readText() } catch (e: Exception) { "" }
    private fun segment(
        text: String, start: String, length: Int
    ): String {
        val at = text.indexOf(start)
        if (at < 0) return ""
        return text.substring(
            at, minOf(text.length, at + length))
    }

    @JvmStatic fun main(args: Array<String?>?) {
        val base = "app/src/main/java/com/ali/icyng/"
        val store = src(base + "MitmCertStore.kt")
        val certGen = src(base + "CertGen.kt")
        val main = src(base + "MainActivity.kt")
        val service = src(base + "IcyVpnService.kt")

        // Encrypted-at-rest store contract.
        check("store-aes256gcm-android-keystore",
            store.contains("\"AndroidKeyStore\"") &&
                store.contains("\"AES/GCM/NoPadding\"") &&
                store.contains(".setKeySize(256)") &&
                store.contains("ENC_FILE: String = \"mycert.key.enc\"") &&
                store.contains("no plaintext fallback"))
        check("store-save-migrate-materialize-api",
            store.contains("fun saveGeneratedPair(") &&
                store.contains("fun migrateLegacyPair(") &&
                store.contains("fun materializeKeyForCore(") &&
                store.contains("fun deleteMaterializedKey(") &&
                store.contains("fun configNeedsMaterializedKey(") &&
                store.contains("fun isProtectedAssetName("))
        val materialize = segment(
            store, "fun materializeKeyForCore(", 900)
        check("materialize-only-when-status-ok",
            materialize.indexOf("status(dir") in
                0 until materialize.indexOf("readKeyPem(dir)") &&
                materialize.indexOf("readKeyPem(dir)") in
                0 until materialize.indexOf(
                    "writeBytesAtomicOwnerOnly(keyFile(dir)"))
        check("checked-cleanup-no-clean-success-on-leftover",
            store.contains("var committed = false") &&
                store.contains("committed = true") &&
                store.contains(
                    "checkedDelete(legacy)") &&
                store.contains(
                    "mitm-plaintext-delete-failed") &&
                store.contains("KEY_BAK_FILE + \".import-tmp\""))
        check("protected-names-cover-tmp-and-import-tmp",
            store.contains("out.add(name + \".tmp\")") &&
                store.contains(
                    "out.add(name + \".import-tmp\")") &&
                store.contains("for (name in PROTECTED_NAMES)"))
        check("certgen-memory-only-contract",
            certGen.contains("MitmCertStore.saveGeneratedPair") &&
                certGen.contains(
                    "never by writing mycert.key plaintext"))

        // MainActivity wiring: explicit click generates, the
        // encrypted store persists, plaintext is never written
        // by the UI, and existence is read from the pair shape
        // (encrypted or legacy), not from mycert.key.
        val generate = segment(
            main, "CertGen.generate(\"IcyNG Personal CA\")", 2600)
        check("main-generate-saves-encrypted-only",
            generate.contains(
                "MitmCertStore.saveGeneratedPair(getFilesDir()") &&
                !generate.contains("writeFileAtomic(key") &&
                !generate.contains("copyFile(key") &&
                !main.contains(
                    "File(getFilesDir(), \"mycert.key\").exists()"))
        check("main-pair-shape-and-legacy-migration-wired",
            main.contains(
                "MitmCertStore.hasAnyPairShape(getFilesDir())") &&
                main.contains(
                    "MitmCertStore.migrateLegacyPair(getFilesDir())") &&
                main.contains(
                    "MitmCertStore.deletePair(getFilesDir())"))
        check("main-assets-cannot-import-or-delete-pair",
            main.contains(
                "MitmCertStore.isProtectedAssetName(name)") &&
                main.contains(
                    "names.removeAll { MitmCertStore.isProtectedAssetName(it) }"))

        // Service wiring: status from the encrypted store (no
        // plaintext key read), materialize immediately before
        // startLoop only for configs referencing mycert.key,
        // and secure-delete in the common teardown funnel.
        check("service-status-from-encrypted-store",
            service.contains("MitmCertStore.status(") &&
                !service.contains(
                    "readSmallFile(java.io.File(getFilesDir(), \"mycert.key\"))"))
        val startLoopAt = service.indexOf("(core)!!.startLoop(config")
        val materializeAt = service.indexOf(
            "MitmCertStore.materializeKeyForCore(getFilesDir())")
        check("service-materializes-before-startloop",
            service.contains(
                "MitmCertStore.configNeedsMaterializedKey(config)") &&
                materializeAt >= 0 && startLoopAt > materializeAt &&
                startLoopAt - materializeAt < 2600)
        val teardown = segment(
            service, "private fun stopCoreOnlyLocked(keepTun: Boolean)",
            9000)
        check("service-deletes-materialized-key-in-teardown",
            teardown.indexOf("(coreStop)!!.stopLoop()") in
                0 until teardown.indexOf(
                    "MitmCertStore.deleteMaterializedKey(getFilesDir())"))

        println("MitmPrivateGuardTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
