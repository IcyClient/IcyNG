package com.ali.icyng;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.DecodeHintType;
import com.google.zxing.Result;
import java.util.EnumMap;
import java.util.Collections;
import com.google.zxing.common.HybridBinarizer;

/** Pure QR frame decoding (ZXing core, Apache-2.0); JVM-tested. */
public final class QrDecode {
    private QrDecode() {}

    /** Rotate a luminance plane 90 degrees clockwise. */
    static boolean validDims(long len, int width, int height) {
        return width > 0 && height > 0 && width <= 8192 && height <= 8192
                && (long) width * height <= len
                && (long) width * height <= 64L * 1024 * 1024;
    }
    private static MultiFormatReader qrReader() {
        MultiFormatReader r = new MultiFormatReader();
        EnumMap<DecodeHintType, Object> hints =
                new EnumMap<>(DecodeHintType.class);
        hints.put(DecodeHintType.POSSIBLE_FORMATS,
                Collections.singletonList(BarcodeFormat.QR_CODE));
        hints.put(DecodeHintType.CHARACTER_SET, "UTF-8");
        hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
        r.setHints(hints);
        return r;
    }

    public static byte[] rotate90(byte[] data, int width, int height) {
        if (data == null || !validDims(data.length, width, height))
            return new byte[0];
        byte[] out = new byte[width * height];
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                out[x * height + (height - 1 - y)] = data[y * width + x];
            }
        }
        return out;
    }

    /** Main rear camera: focal length closest to a normal main lens
     *  (~4.5mm), so ultra-wide (~2mm), macro and tele are avoided.
     *  focals[i] <= 0 means unknown. Returns index or -1. */
    public static int pickMainCamera(float[] focals) {
        if (focals == null) return -1;
        int best = -1; float bestDiff = Float.MAX_VALUE;
        for (int i = 0; i < focals.length; i++) {
            if (!Float.isFinite(focals[i]) || focals[i] <= 0) continue;
            float d = Math.abs(focals[i] - 4.5f);
            if (d < bestDiff) { bestDiff = d; best = i; }
        }
        return best;
    }

    /**
     * Pick a camera preview size: aspect closest to the screen
     * (so the preview is not stretched), preferring a short side
     * near 720px among close-aspect sizes — the closest-aspect
     * size alone could be a tiny 176x144 that cannot decode, and
     * the largest size makes per-frame decode lag. sizes are
     * {width,height} pairs (sensor orientation); returns index
     * or -1.
     */
    public static int pickPreviewSize(int[][] sizes, int screenW,
                                      int screenH) {
        if (sizes == null || screenW <= 0 || screenH <= 0) return -1;
        double screenAspect = (double) Math.max(screenW, screenH)
                / Math.min(screenW, screenH);
        double bestDiff = Double.MAX_VALUE;
        for (int[] s : sizes) {
            if (s == null || s.length < 2 || s[0] <= 0 || s[1] <= 0) {
                continue;
            }
            double a = (double) Math.max(s[0], s[1])
                    / Math.min(s[0], s[1]);
            bestDiff = Math.min(bestDiff, Math.abs(a - screenAspect));
        }
        if (bestDiff == Double.MAX_VALUE) return -1;
        int best = -1;
        double bestScore = Double.MAX_VALUE;
        for (int i = 0; i < sizes.length; i++) {
            int[] s = sizes[i];
            if (s == null || s.length < 2 || s[0] <= 0 || s[1] <= 0) {
                continue;
            }
            double a = (double) Math.max(s[0], s[1])
                    / Math.min(s[0], s[1]);
            double diff = Math.abs(a - screenAspect);
            if (diff > bestDiff + 0.08) continue;
            int shortSide = Math.min(s[0], s[1]);
            // Short side near 720; below 480 is heavily penalized.
            double score = Math.abs(shortSide - 720) / 720.0
                    + (shortSide < 480 ? 2.0 : 0.0) + diff;
            if (score < bestScore) { bestScore = score; best = i; }
        }
        return best;
    }

    /**
     * SurfaceView size that covers the screen at the preview's
     * real aspect (center-crop, never stretched). rotated90 means
     * the sensor image is rotated for display (portrait phone),
     * so its displayed width/height swap.
     */
    public static int[] coverSize(int screenW, int screenH,
                                  int previewW, int previewH,
                                  boolean rotated90) {
        if (screenW <= 0 || screenH <= 0 || previewW <= 0
                || previewH <= 0) {
            return new int[]{Math.max(1, screenW), Math.max(1, screenH)};
        }
        double aspect = rotated90
                ? (double) previewH / previewW
                : (double) previewW / previewH; // displayed w/h
        int vw = screenW;
        int vh = (int) Math.round(screenW / aspect);
        if (vh < screenH) {
            vh = screenH;
            vw = (int) Math.round(screenH * aspect);
        }
        return new int[]{Math.max(1, vw), Math.max(1, vh)};
    }

    /** Decode only the centered square (70% of the short side), the
     *  same area the on-screen frame shows in the middle. */
    public static String decodeCenter(byte[] data, int width, int height) {
        if (data == null || !validDims(data.length, width, height)) return "";
        try {
            byte[] rotated = rotate90(data, width, height);
            int w = height, h = width;
            int side = (int) (Math.min(w, h) * 0.7f);
            int left = (w - side) / 2, top = (h - side) / 2;
            PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(
                    rotated, w, h, left, top, side, side, false);
            return decodeSource(source);
        } catch (Exception e) { return ""; }
    }

    /** Decode a gallery image (ARGB pixels), or "" when no QR. */
    public static String decodePixels(int[] pixels, int width, int height) {
        if (pixels == null || !validDims(pixels.length, width, height)) return "";
        try {
            RGBLuminanceSource source =
                    new RGBLuminanceSource(width, height, pixels);
            try {
                Result result = qrReader().decodeWithState(
                        new BinaryBitmap(new HybridBinarizer(source)));
                if (result != null && result.getText() != null)
                    return result.getText();
            } catch (Exception ignored) {}
            // Inverted QR (white on black) retry.
            Result inv = qrReader().decodeWithState(new BinaryBitmap(
                    new HybridBinarizer(source.invert())));
            return inv == null || inv.getText() == null
                    ? "" : inv.getText();
        } catch (Exception e) { return ""; }
    }

    /** Normal decode, then inverted (white-on-black) retry: the
     *  gallery path had it, camera paths did not (audit v2.29). */
    private static String decodeSource(
            com.google.zxing.LuminanceSource source) {
        try {
            Result result = qrReader().decodeWithState(
                    new BinaryBitmap(new HybridBinarizer(source)));
            if (result != null && result.getText() != null)
                return result.getText();
        } catch (Exception ignored) {}
        try {
            Result inv = qrReader().decodeWithState(new BinaryBitmap(
                    new HybridBinarizer(source.invert())));
            return inv == null || inv.getText() == null
                    ? "" : inv.getText();
        } catch (Exception e) {
            return "";
        }
    }

    /** Decode one camera frame (NV21 luminance), or "" when no QR. */
    public static String decodeFrame(byte[] data, int width, int height) {
        if (data == null || !validDims(data.length, width, height)) return "";
        try {
            byte[] rotated = rotate90(data, width, height);
            PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(
                    rotated, height, width, 0, 0, height, width, false);
            return decodeSource(source);
        } catch (Exception e) {
            return "";
        }
    }
}
