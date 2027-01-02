package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** QR share cap must match EC-M capacity: content that passes
 *  qrShareError must encode, not fail later in ZXing. */
object QrCapGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        check("qr-cap-ec-m", QrDecode.QR_MAX_UTF8_BYTES == 2300)
        check("qr-cap-at-limit-ok",
            QrDecode.qrShareError("a".repeat(2300)).isEmpty())
        check("qr-cap-over-limit-too-big",
            QrDecode.qrShareError("a".repeat(2301)) == "too_big")
        check("qr-cap-old-2900-too-big",
            QrDecode.qrShareError("a".repeat(2900)) == "too_big")
        val src = String(Files.readAllBytes(Paths.get(
            "app/src/main/java/com/ali/icyng/QrDecode.kt")), Charsets.UTF_8)
        check("qr-ec-m-pinned",
            src.contains("ErrorCorrectionLevel.M"))
        println("QrCapGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
