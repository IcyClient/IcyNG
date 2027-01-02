package com.ali.icyng
object V306Test {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        // Case-variant service/cert keys stripped (audit P1)
        var cfg = MiniJson.parseObject(
            "{\"API\":{\"x\":1},\"Metrics\":{},\"Reverse\":{},\"Log\":{},"
            + "\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\"}],"
            + "\"inbounds\":[{\"protocol\":\"tunnel\",\"streamSettings\":"
            + "{\"tlsSettings\":{\"Certificates\":[{\"Usage\":\"issue\","
            + "\"CertificateFile\":\"mycert.crt\",\"KeyFile\":\"mycert.key\","
            + "\"key\":\"SECRET\",\"buildChain\":true}]}}}]}")!!
        XrayConfig.stripVerifyCertificates(cfg)
        for (k in arrayOf("api", "metrics", "reverse", "log")) {
            XrayConfig.ciRemove(cfg, k)
        }
        var out = MiniJson.stringify(cfg)!!
        check("v306 case-variant API stripped",
            !out.contains("API") && !out.contains("Metrics"))
        check("v306 inline key stripped", !out.contains("SECRET"))
        check("v306 exact mitm pair kept",
            out.contains("mycert.crt") && out.contains("mycert.key"))
        check("v306 structural mitm",
            Profile.isStructuralMitm306(cfg))
        var remark = MiniJson.parseObject(
            "{\"remarks\":\"mycert.crt mycert.key\"}")!!
        check("v306 remarks not mitm",
            !Profile.isStructuralMitm306(remark))
        // rawConfig export sanitization
        var clean = StoreData.sanitizeRawConfig306(
            "{\"user_allow_insecure\":\"1\",\"inbounds\":[{"
            + "\"protocol\":\"tunnel\",\"streamSettings\":"
            + "{\"tlsSettings\":{\"certificates\":[{\"usage\":\"issue\","
            + "\"certificateFile\":\"mycert.crt\","
            + "\"keyFile\":\"mycert.key\",\"key\":\"SECRET2\"}]}}}]}")
        check("v306 rawConfig sanitized", clean != null
            && !clean.contains("SECRET2")
            && !clean.contains("user_allow_insecure")
            && clean.contains("mycert.crt"))
        check("v306 rawConfig bad dropped",
            StoreData.sanitizeRawConfig306("{bad") == null)
        // CertGen.info agrees with Profile fingerprint
        var g = CertGen.generate("IcyNG Test CA")!!
        var info = CertGen.info(g.certPem)!!
        check("v306 cert fingerprint agrees",
            info.fingerprint == Profile.certFingerprintSha256(g.certPem))
        var doubled = CertGen.info(g.certPem + g.certPem)!!
        // qa-fixed stricter rule wins over vc306 first-block:
        // appended certs are rejected, not silently ignored.
        check("v306 doubled pem rejected",
            doubled.fingerprint!!.isEmpty())
        check("v306 generated CA status ok",
            Profile.mitmCertStatus(g.certPem, g.keyPem,
                System.currentTimeMillis()) == "ok")
        println("V306Test passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
