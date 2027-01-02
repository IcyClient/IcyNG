package com.ali.icyng

import com.google.zxing.BarcodeFormat
import com.google.zxing.common.BitMatrix
import com.google.zxing.qrcode.QRCodeWriter

/** Synthetic QR decode test: encode a fake link, decode the frame. */
open class QrTest {
    companion object {
        internal @JvmField var pass: Int = 0
        internal @JvmField var fail: Int = 0
        internal @JvmStatic fun ok(name: String?, cond: Boolean) {
            if (cond) {
                pass++
            } else {
                fail++
                (System.out)!!.println(("FAIL " + name))
            }
        }
        @JvmStatic fun main(args: Array<String?>?) {
            var link: String? = ("vless://00000000-0000-4000-8000-000000000001" + "@example.com:443?security=tls#Synthetic")
            var matrix: BitMatrix? = QRCodeWriter().encode(link, BarcodeFormat.QR_CODE, 240, 240)
            var w: Int = (matrix)!!.getWidth()
            var h: Int = (matrix)!!.getHeight()
            // Camera frame is landscape; QR upright after rotate90 means
            // the frame holds it rotated -90. Build that frame.
            var frame: ByteArray? = ByteArray((w * h))
            var y____loop1: Int = 0
            __loop1@ while ((y____loop1 < h)) {
                var x____loop2: Int = 0
                __loop2@ while ((x____loop2 < w)) {
                    (frame)!![((y____loop1 * w) + x____loop2)] = ((if ((matrix)!!.`get`(x____loop2, y____loop1)) 0 else 255)).toByte()
                    x____loop2++
                }
                y____loop1++
            }
            var cameraFrame: ByteArray? = QrDecode.rotate90(QrDecode.rotate90(QrDecode.rotate90(frame, w, h), h, w), w, h)
            var decoded: String? = QrDecode.decodeFrame(cameraFrame, w, h)
            ok("qr-decode-link", (link)!!.equals(decoded))
            ok("qr-imports", ((Profile.parseImport(decoded))!!.size == 1))
            ok("qr-blank-frame", (QrDecode.decodeFrame(ByteArray((w * h)), w, h))!!.isEmpty())
            // Gallery pixels decode (ARGB image).
            var px: IntArray? = IntArray((w * h))
            var y____loop3: Int = 0
            __loop3@ while ((y____loop3 < h)) {
                var x____loop4: Int = 0
                __loop4@ while ((x____loop4 < w)) {
                    (px)!![((y____loop3 * w) + x____loop4)] = (if ((matrix)!!.`get`(x____loop4, y____loop3)) (0xFF000000).toInt() else (0xFFFFFFFF).toInt())
                    x____loop4++
                }
                y____loop3++
            }
            ok("qr-gallery-pixels", (link)!!.equals(QrDecode.decodePixels(px, w, h)))
            // Center crop: QR centered in a larger frame decodes.
            var W: Int = 480
            var H: Int = 480
            var big: ByteArray? = ByteArray((W * H))
            java.util.Arrays.fill(big, (255).toByte())
            var y____loop5: Int = 0
            __loop5@ while ((y____loop5 < h)) {
                var x____loop6: Int = 0
                __loop6@ while ((x____loop6 < w)) {
                    (big)!![(((((y____loop5 + 120)) * W) + x____loop6) + 120)] = (frame)!![((y____loop5 * w) + x____loop6)]
                    x____loop6++
                }
                y____loop5++
            }
            var bigCam: ByteArray? = QrDecode.rotate90(QrDecode.rotate90(QrDecode.rotate90(big, W, H), H, W), W, H)
            ok("qr-center-crop", (link)!!.equals(QrDecode.decodeCenter(bigCam, W, H)))
            // Main camera pick: wide 2.2, main 4.6, tele 9.0 -> main.
            ok("qr-main-camera", (QrDecode.pickMainCamera(floatArrayOf(2.2f, 4.6f, 9.0f)) == 1))
            ok("qr-main-camera-unknown", (QrDecode.pickMainCamera(floatArrayOf(0f, 0f)) == -(1)))
            (System.out)!!.println((((("QrTest: " + pass) + " passed, ") + fail) + " failed"))
            if ((fail > 0)) {
                System.exit(1)
            }
        }
    }
}
