package com.ali.icyng
object V306QaTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        // Backup: unsanitizable / variant rawConfig dropped
        var payload = "{\"profiles\":[{\"params\":{" +
            "\"rawConfig\":\"{bad SECRET1\"," +
            "\"RawConfig\":\"{\\\"key\\\":\\\"SECRET2\\\"}\"," +
            "\"other\":\"x\"}}]}"
        var stripped = Backup.stripBackupExport(payload)!!
        check("v306qa backup bad rawConfig dropped",
            !stripped.contains("SECRET1")
                && !stripped.contains("SECRET2")
                && !stripped.contains("RawConfig"))
        // sanitize strips insecure keys case-insensitively
        var clean = StoreData.sanitizeRawConfig306(
            "{\"outbounds\":[{\"protocol\":\"vless\"," +
            "\"streamSettings\":{\"tlsSettings\":{" +
            "\"AllowInsecure\":true,\"skipCertVerify\":true," +
            "\"serverName\":\"example.com\"}}}]}")
        check("v306qa sanitize insecure stripped", clean != null
            && !clean.lowercase().contains("allowinsecure")
            && !clean.lowercase().contains("skipcertverify")
            && clean.contains("example.com"))
        // Structural MITM: nested remarks shape is not MITM
        var nested = MiniJson.parseObject(
            "{\"remarks\":{\"protocol\":\"tunnel\"," +
            "\"streamSettings\":{\"security\":\"tls\"," +
            "\"tlsSettings\":{\"certificates\":[{" +
            "\"usage\":\"issue\"," +
            "\"certificateFile\":\"mycert.crt\"," +
            "\"keyFile\":\"mycert.key\"}]}}}," +
            "\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\"}]}")!!
        check("v306qa nested remarks not mitm",
            !Profile.isStructuralMitm306(nested))
        var real = MiniJson.parseObject(
            "{\"inbounds\":[{\"protocol\":\"tunnel\"," +
            "\"streamSettings\":{\"security\":\"tls\"," +
            "\"tlsSettings\":{\"certificates\":[{" +
            "\"usage\":\"issue\"," +
            "\"certificateFile\":\"mycert.crt\"," +
            "\"keyFile\":\"mycert.key\"}]}}}]," +
            "\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\"}]}")!!
        check("v306qa real inbound mitm",
            Profile.isStructuralMitm306(real))
        var wrongSec = MiniJson.parseObject(
            "{\"inbounds\":[{\"protocol\":\"tunnel\"," +
            "\"streamSettings\":{\"security\":\"reality\"," +
            "\"tlsSettings\":{\"certificates\":[{" +
            "\"usage\":\"issue\"," +
            "\"certificateFile\":\"mycert.crt\"," +
            "\"keyFile\":\"mycert.key\"}]}}}]}")!!
        check("v306qa wrong security not mitm",
            !Profile.isStructuralMitm306(wrongSec))
        // Extra PEM block rejected by CA status
        var g = CertGen.generate("IcyNG QA CA")!!
        check("v306qa ca ok",
            Profile.mitmCertStatus(g.certPem, g.keyPem,
                System.currentTimeMillis()) == "ok")
        check("v306qa doubled cert pem rejected",
            Profile.mitmCertStatus(g.certPem + g.certPem,
                g.keyPem, System.currentTimeMillis()) != "ok")
        // Folded duplicate custom keys rejected in buildCustom
        // (qa-fixed basis; vc30600 alone did not have this)
        var p = Profile()
        p.protocol = "custom"
        p.params!!["rawConfig"] =
            "{\"routing\":{},\"Routing\":{}," +
            "\"outbounds\":[{\"tag\":\"p\"," +
            "\"protocol\":\"vless\",\"settings\":{}}]}"
        var rejected = false
        try {
            XrayConfig.buildCustom(p, XrayConfig.Options(), false)
        } catch (e: Exception) { rejected = true }
        check("v306qa folded routing rejected", rejected)
        // No NIO Files in main sources (minSdk 24)
        var mainDir = java.io.File(
            "app/src/main/java/com/ali/icyng")
        var nio = 0
        for (f in mainDir.listFiles()!!) {
            if (f.name.endsWith(".kt")
                && f.readText().contains("java.nio.file.Files")) nio++
        }
        check("v306qa no nio Files main", nio == 0)
        println("V306QaTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
