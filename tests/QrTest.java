package com.ali.icyng;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;

/** Synthetic QR decode test: encode a fake link, decode the frame. */
public class QrTest {
    static int pass = 0, fail = 0;
    static void ok(String name, boolean cond) {
        if (cond) pass++; else { fail++; System.out.println("FAIL " + name); }
    }
    public static void main(String[] args) throws Exception {
        String link = "vless://00000000-0000-4000-8000-000000000001"
                + "@example.com:443?security=tls#Synthetic";
        BitMatrix matrix = new QRCodeWriter().encode(
                link, BarcodeFormat.QR_CODE, 240, 240);
        int w = matrix.getWidth(), h = matrix.getHeight();
        // Camera frame is landscape; QR upright after rotate90 means
        // the frame holds it rotated -90. Build that frame.
        byte[] frame = new byte[w * h];
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                frame[y * w + x] = (byte) (matrix.get(x, y) ? 0 : 255);
            }
        }
        byte[] cameraFrame = QrDecode.rotate90(
                QrDecode.rotate90(QrDecode.rotate90(frame, w, h), h, w), w, h);
        String decoded = QrDecode.decodeFrame(cameraFrame, w, h);
        ok("qr-decode-link", link.equals(decoded));
        ok("qr-imports", Profile.parseImport(decoded).size() == 1);
        ok("qr-blank-frame", QrDecode.decodeFrame(new byte[w * h], w, h).isEmpty());
        // Gallery pixels decode (ARGB image).
        int[] px = new int[w * h];
        for (int y = 0; y < h; y++) for (int x = 0; x < w; x++)
            px[y * w + x] = matrix.get(x, y) ? 0xFF000000 : 0xFFFFFFFF;
        ok("qr-gallery-pixels", link.equals(QrDecode.decodePixels(px, w, h)));
        // Center crop: QR centered in a larger frame decodes.
        int W = 480, H = 480;
        byte[] big = new byte[W * H];
        java.util.Arrays.fill(big, (byte) 255);
        for (int y = 0; y < h; y++) for (int x = 0; x < w; x++)
            big[(y + 120) * W + x + 120] = frame[y * w + x];
        byte[] bigCam = QrDecode.rotate90(QrDecode.rotate90(
                QrDecode.rotate90(big, W, H), H, W), W, H);
        ok("qr-center-crop", link.equals(QrDecode.decodeCenter(bigCam, W, H)));
        // Main camera pick: wide 2.2, main 4.6, tele 9.0 -> main.
        ok("qr-main-camera", QrDecode.pickMainCamera(
                new float[]{2.2f, 4.6f, 9.0f}) == 1);
        ok("qr-main-camera-unknown", QrDecode.pickMainCamera(
                new float[]{0f, 0f}) == -1);
        System.out.println("QrTest: " + pass + " passed, " + fail + " failed");
        if (fail > 0) System.exit(1);
    }
}
