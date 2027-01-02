package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** QR audit f95122aa: gallery import explicit failure, main-camera
 *  pick without assuming Camera2 id == legacy index, shared-QR
 *  UTF-8 hint + explicit 2300-byte cap (EC level M) (no truncated QR), clipboard
 *  on the UI thread with an explicit empty message, and QR bitmap
 *  via one setPixels off the UI thread. Synthetic only. */
object V297QrTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        // ---- Shared QR: 2300 UTF-8 byte cap, explicit errors ----
        check("qr-cap-2300", QrDecode.QR_MAX_UTF8_BYTES == 2300)
        check("qr-share-null-empty", QrDecode.qrShareError(null) == "empty")
        check("qr-share-blank-empty", QrDecode.qrShareError("   ") == "empty")
        check("qr-share-ok", QrDecode.qrShareError("vless://x@example.com:443#n") == "")
        check("qr-share-2300-ascii-ok",
            QrDecode.qrShareError("a".repeat(2300)) == "")
        check("qr-share-2301-ascii-too-big",
            QrDecode.qrShareError("a".repeat(2301)) == "too_big")
        // Persian chars are 2 UTF-8 bytes: the cap is bytes, not chars.
        check("qr-share-2300-utf8-bytes-ok",
            QrDecode.qrShareError("س".repeat(1150)) == "")
        check("qr-share-2302-utf8-bytes-too-big",
            QrDecode.qrShareError("س".repeat(1151)) == "too_big")
        check("qr-share-mixed-2301-bytes-too-big",
            QrDecode.qrShareError("a".repeat(2299) + "س") == "too_big")

        // Over-cap / empty content throws; it never yields a QR of
        // truncated (incomplete) content.
        var tooBigThrew = false
        try {
            QrDecode.encodeQrPixels("a".repeat(2331), 720)
        } catch (e: IllegalArgumentException) {
            tooBigThrew = e.message == "too_big"
        }
        check("qr-encode-too-big-throws", tooBigThrew)
        var emptyThrew = false
        try {
            QrDecode.encodeQrPixels("  ", 720)
        } catch (e: IllegalArgumentException) {
            emptyThrew = e.message == "empty"
        }
        check("qr-encode-empty-throws", emptyThrew)
        var badSizeThrew = false
        try {
            QrDecode.encodeQrPixels("vless://x@example.com:443#n", 0)
        } catch (e: IllegalArgumentException) {
            badSizeThrew = true
        }
        check("qr-encode-bad-size-throws", badSizeThrew)

        // UTF-8 hint: a Persian name round-trips exactly.
        val faLink = "vless://00000000-0000-4000-8000-000000000001" +
            "@example.com:443?security=tls#سلام-دنیا"
        val faPixels = QrDecode.encodeQrPixels(faLink, 720)
        check("qr-pixels-size", faPixels.size == 720 * 720)
        check("qr-pixels-black-white-only", faPixels.all {
            it == 0xFF000000.toInt() || it == 0xFFFFFFFF.toInt()
        })
        check("qr-pixels-quiet-zone", faPixels[0] == 0xFFFFFFFF.toInt())
        check("qr-utf8-roundtrip",
            QrDecode.decodePixels(faPixels, 720, 720) == faLink)

        // Exactly at the cap still encodes (EC level M) and decodes.
        val maxContent = "aB3-._~".repeat(333).substring(0, 2300)
        val maxPixels = QrDecode.encodeQrPixels(maxContent, 720)
        check("qr-2300-encodes", maxPixels.size == 720 * 720 &&
            maxPixels.any { it == 0xFF000000.toInt() })
        check("qr-2300-roundtrip",
            QrDecode.decodePixels(maxPixels, 720, 720) == maxContent)

        // ---- Main camera: no Camera2-id == legacy assumption ----
        // Shuffled ids: main (4.6mm) is legacy 0, ultra (2.2) legacy 2.
        check("cam-main-by-focal", QrDecode.pickLegacyBackCamera(
            arrayOf("2", "1", "0"),
            booleanArrayOf(true, false, true),
            floatArrayOf(2.2f, 0f, 4.6f),
            booleanArrayOf(true, false, true)) == 0)
        check("cam-tele-avoided", QrDecode.pickLegacyBackCamera(
            arrayOf("0", "1", "2", "3"),
            booleanArrayOf(true, false, true, true),
            floatArrayOf(9.0f, 0f, 4.5f, 2.2f),
            booleanArrayOf(true, false, true, true)) == 2)
        // Non-numeric (logical) back id: incomplete mapping, first
        // legacy back instead of ranking the partial set.
        check("cam-nonnumeric-id-fallback", QrDecode.pickLegacyBackCamera(
            arrayOf("logical-main", "2"),
            booleanArrayOf(true, true),
            floatArrayOf(4.5f, 2.2f),
            booleanArrayOf(true, false, true)) == 0)
        // Id pointing at a legacy FRONT camera is not trusted.
        check("cam-id-front-mismatch-fallback", QrDecode.pickLegacyBackCamera(
            arrayOf("1", "2"),
            booleanArrayOf(true, true),
            floatArrayOf(4.5f, 2.2f),
            booleanArrayOf(true, false, true)) == 0)
        // Out-of-range id likewise.
        check("cam-id-out-of-range-fallback", QrDecode.pickLegacyBackCamera(
            arrayOf("7", "2"),
            booleanArrayOf(true, true),
            floatArrayOf(4.5f, 2.2f),
            booleanArrayOf(true, false, true)) == 0)
        // Back-count disagreement (logical camera): fallback.
        check("cam-count-mismatch-fallback", QrDecode.pickLegacyBackCamera(
            arrayOf("0"),
            booleanArrayOf(true),
            floatArrayOf(4.5f),
            booleanArrayOf(true, false, true)) == 0)
        // A non-numeric FRONT id does not block a clean back pick.
        check("cam-front-nonnumeric-ok", QrDecode.pickLegacyBackCamera(
            arrayOf("front-logical", "2", "0"),
            booleanArrayOf(false, true, true),
            floatArrayOf(0f, 2.2f, 4.6f),
            booleanArrayOf(true, false, true)) == 0)
        // Unknown focals / missing Camera2 data: first legacy back.
        check("cam-unknown-focal-fallback", QrDecode.pickLegacyBackCamera(
            arrayOf("0", "2"),
            booleanArrayOf(true, true),
            floatArrayOf(0f, 0f),
            booleanArrayOf(true, false, true)) == 0)
        check("cam-null-camera2-fallback", QrDecode.pickLegacyBackCamera(
            null, null, null,
            booleanArrayOf(false, true, true)) == 1)
        // No legacy back camera: explicit -1, never front index 0.
        check("cam-no-back-minus-one", QrDecode.pickLegacyBackCamera(
            arrayOf("0"), booleanArrayOf(false), floatArrayOf(0f),
            booleanArrayOf(false)) == -1)
        check("cam-no-legacy-minus-one", QrDecode.pickLegacyBackCamera(
            null, null, null, BooleanArray(0)) == -1)

        // ---- Source guards: gallery / clipboard / bitmap ----
        val scan = read("app/src/main/java/com/ali/icyng/QrScanActivity.kt")
        check("gallery-error-logged",
            scan.contains("gallery QR import failed"))
        check("gallery-error-to-user",
            scan.contains("qr_not_found) + \" (\" + failure"))
        check("gallery-no-image-explicit",
            scan.contains("returned OK with no image"))
        check("gallery-picker-failure-explicit",
            scan.contains("gallery picker unavailable"))
        check("gallery-no-silent-catch",
            !scan.contains("catch (ignored: Exception) {\n            }\n            var result"))
        check("camera-lens-facing-back",
            scan.contains("LENS_FACING_BACK"))
        check("camera-no-parseint-id",
            !scan.contains("Integer.parseInt(id)"))
        check("camera-uses-legacy-pick",
            scan.contains("pickLegacyBackCamera"))
        check("camera-no-back-explicit-fail",
            scan.contains("no back camera available"))

        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("share-qr-cap-check", main.contains("qrShareError(content)"))
        check("share-qr-too-big-toast", main.contains("R.string.qr_too_big"))
        check("share-qr-background", main.contains("\"qr-share\""))
        // batch3-5: density-correct qrPx instead of fixed 720.
        check("share-qr-setpixels", main.contains(".setPixels(pixels, 0, qrPx"))
        check("share-qr-no-setpixel-loop", !main.contains(".setPixel("))
        check("qr-result-empty-explicit",
            main.contains("QR scan returned OK with empty result"))
        check("clipboard-import-ui-thread",
            main.contains("fun importFromClipboard()") &&
                main.contains("clipboard import: clip is empty"))
        check("clipboard-copy-ui-thread",
            main.contains("clipboard copy refused: empty text"))
        check("clipboard-empty-message",
            main.contains("toast(getString(R.string.clipboard_empty))"))
        check("toast-ui-thread-and-empty-guard",
            main.contains("empty toast suppressed"))
        check("copyable-blank-is-empty",
            main.contains("!(s.isNullOrBlank())"))

        val decode = read("app/src/main/java/com/ali/icyng/QrDecode.kt")
        check("encode-utf8-hint",
            decode.contains("EncodeHintType.CHARACTER_SET") &&
                decode.contains("\"UTF-8\""))
        check("encode-ec-level-m",
            decode.contains("ErrorCorrectionLevel.M"))

        println("V297QrTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
