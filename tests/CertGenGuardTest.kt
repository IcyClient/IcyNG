package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** batch11-13/14 source guards. */
object CertGenGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        val src = String(Files.readAllBytes(Paths.get(
            "app/src/main/java/com/ali/icyng/CertGen.kt")),
            Charsets.UTF_8)
        check("pem-b64-strict", src.contains("pem-b64"))
        check("generalized-time", src.contains("tlv(0x18"))
        // Item 25 contract: generation is in-memory only;
        // persistence is the encrypted MitmCertStore path,
        // never a plaintext mycert.key write by the caller.
        check("generate-memory-only-encrypted-store-contract",
            src.contains("returns the private-key PEM in") &&
                src.contains(
                    "MitmCertStore.saveGeneratedPair") &&
                src.contains("never by writing mycert.key plaintext") &&
                !src.contains(
                    "private key is written only to the app-private"))
        val generated = CertGen.generate("IcyNG Guard CA")!!
        check("generated-pair-passes-store-validation",
            "ok".equals(Profile.mitmCertStatus(
                generated.certPem, generated.keyPem,
                System.currentTimeMillis())) &&
                CertGen.info(generated.certPem)!!
                    .fingerprint!!.isNotEmpty())
        val bad = CertGen.info(
            "-----BEGIN CERTIFICATE-----\n@@@\n"
                + "-----END CERTIFICATE-----")!!
        check("bad-pem-empty-fingerprint",
            bad.fingerprint!!.isEmpty() && bad.der!!.isEmpty())
        println("CertGenGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
