package com.ali.icyng

import com.google.zxing.BinaryBitmap
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.BarcodeFormat
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.Result
import com.google.zxing.common.BitMatrix
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.util.EnumMap
import java.util.Collections
import com.google.zxing.common.HybridBinarizer

/** Pure QR frame decoding (ZXing core, Apache-2.0); JVM-tested. */
class QrDecode {
    private constructor() {
    }
    companion object {
        /** Rotate a luminance plane 90 degrees clockwise. */
        internal @JvmStatic fun validDims(len: Long, width: Int, height: Int): Boolean {
            return ((((((width > 0) && (height > 0)) && (width <= 8192)) && (height <= 8192)) && (((width).toLong() * height) <= len)) && (((width).toLong() * height) <= ((64L * 1024) * 1024)))
        }
        private @JvmStatic fun qrReader(): MultiFormatReader? {
            var r: MultiFormatReader? = MultiFormatReader()
            var hints: EnumMap<DecodeHintType, Any?>? = EnumMap<DecodeHintType, Any?>(DecodeHintType::class.java)
            (hints)!!.put(DecodeHintType.POSSIBLE_FORMATS, Collections.singletonList(BarcodeFormat.QR_CODE))
            (hints)!!.put(DecodeHintType.CHARACTER_SET, "UTF-8")
            (hints)!!.put(DecodeHintType.TRY_HARDER, java.lang.Boolean.TRUE)
            (r)!!.setHints(hints)
            return r
        }
        @JvmStatic fun rotate90(`data`: ByteArray?, width: Int, height: Int): ByteArray? {
            if (((`data` == null) || !(validDims(((data)!!.size).toLong(), width, height)))) {
                return ByteArray(0)
            }
            var `out`: ByteArray? = ByteArray((width * height))
            var y____loop1: Int = 0
            __loop1@ while ((y____loop1 < height)) {
                var x____loop2: Int = 0
                __loop2@ while ((x____loop2 < width)) {
                    (`out`)!![((x____loop2 * height) + (((height - 1) - y____loop1)))] = (`data`)!![((y____loop1 * width) + x____loop2)]
                    x____loop2++
                }
                y____loop1++
            }
            return `out`
        }
        /** Rotate a luminance plane clockwise by 0/90/180/270.
         *  The camera preview displayOrientation is sensor-
         *  dependent (90 typical, 270 on some devices, 0/180 on
         *  landscape-native ones); decoding always rotated a
         *  fixed 90, so the frame-rect mapping was mirrored /
         *  transposed on those devices (audit v3.02). */
        @JvmStatic fun rotate(`data`: ByteArray?, width: Int, height: Int, degrees: Int): ByteArray? {
            if (((`data` == null) || !(validDims(((data)!!.size).toLong(), width, height)))) {
                return ByteArray(0)
            }
            var deg: Int = ((degrees % 360) + 360) % 360
            if (deg == 90) return rotate90(`data`, width, height)
            var out: ByteArray? = ByteArray((width * height))
            var y: Int = 0
            while (y < height) {
                var x: Int = 0
                while (x < width) {
                    var v: Byte = (`data`)!![((y * width) + x)]
                    when (deg) {
                        0 -> (out)!![((y * width) + x)] = v
                        180 -> (out)!![((((height - 1) - y) * width) + ((width - 1) - x))] = v
                        270 -> (out)!![((((width - 1) - x) * height) + y)] = v
                        else -> (out)!![((y * width) + x)] = v
                    }
                    x++
                }
                y++
            }
            return out
        }
        /** Rotated dims for a display orientation. */
        @JvmStatic fun rotatedDims(width: Int, height: Int, degrees: Int): IntArray {
            var deg: Int = ((degrees % 360) + 360) % 360
            return if (deg == 90 || deg == 270) intArrayOf(height, width)
                else intArrayOf(width, height)
        }
        @JvmStatic fun pickMainCamera(focals: FloatArray?): Int {
            if ((focals == null)) {
                return -(1)
            }
            var best: Int = -(1)
            var bestDiff: Float = java.lang.Float.MAX_VALUE
            var i____loop3: Int = 0
            __loop3@ while ((i____loop3 < (focals)!!.size)) {
                if ((!(java.lang.Float.isFinite((focals)!![i____loop3])) || ((focals)!![i____loop3] <= (0).toFloat()))) {
                    i____loop3++
                    continue@__loop3
                }
                var d: Float = Math.abs(((focals)!![i____loop3] - 4.5f))
                if ((d < bestDiff)) {
                    bestDiff = d
                    best = i____loop3
                }
                i____loop3++
            }
            return best
        }
        /**
         * Pick the legacy (Camera.open) index of the main rear camera
         * without assuming a Camera2 id IS a legacy index (audit
         * f95122aa). Camera2 ids are opaque strings: they may be
         * non-numeric (logical/multi cameras) or point at a camera
         * the legacy API enumerates differently. A Camera2 entry is
         * therefore only used for focal-length ranking when ALL of
         * these hold: it is back-facing (LENS_FACING_BACK, passed in
         * [back]), its id parses as an integer, that integer is a
         * valid legacy index, and the legacy camera at that index
         * is itself back-facing ([legacyBack]) — i.e. the two APIs
         * agree on that camera. If any back-facing Camera2 entry
         * cannot be mapped that way, or the back-camera counts of
         * the two APIs disagree (logical/multi cameras), the
         * mapping is incomplete and focal ranking could pick e.g.
         * an ultra-wide over an unmappable main lens, so the first
         * legacy back camera is used instead. The same fallback
         * applies when no focal length is known. Returns -1 when
         * there is no legacy back camera at all (caller must fail
         * explicitly
         * instead of opening e.g. the front camera at index 0).
         */
        @JvmStatic fun pickLegacyBackCamera(ids: Array<String?>?, back: BooleanArray?, focals: FloatArray?, legacyBack: BooleanArray?): Int {
            if (legacyBack == null || legacyBack.isEmpty()) {
                return -1
            }
            var firstBack = -1
            for (i in legacyBack.indices) {
                if (legacyBack[i]) {
                    firstBack = i
                    break
                }
            }
            if (firstBack < 0) {
                return -1
            }
            if (ids == null || back == null || focals == null ||
                back.size != ids.size || focals.size != ids.size) {
                return firstBack
            }
            val candidateLegacy = ArrayList<Int>()
            val candidateFocals = ArrayList<Float>()
            for (i in ids.indices) {
                if (!back[i]) {
                    continue
                }
                // Opaque Camera2 id: only a plain integer that the
                // legacy API also reports as back-facing may map.
                // Any unmappable back camera makes the mapping
                // incomplete: fall back instead of ranking a
                // partial set.
                val legacy = ids[i]?.trim()?.toIntOrNull() ?: return firstBack
                if (legacy !in legacyBack.indices || !legacyBack[legacy] ||
                    candidateLegacy.contains(legacy)) {
                    return firstBack
                }
                candidateLegacy.add(legacy)
                candidateFocals.add(focals[i])
            }
            var legacyBackCount = 0
            for (isBack in legacyBack) {
                if (isBack) {
                    legacyBackCount++
                }
            }
            if (candidateLegacy.isEmpty() || candidateLegacy.size != legacyBackCount) {
                return firstBack
            }
            val arr = FloatArray(candidateFocals.size)
            for (i in candidateFocals.indices) {
                arr[i] = candidateFocals[i]
            }
            val pick = pickMainCamera(arr)
            return if (pick >= 0) candidateLegacy[pick] else firstBack
        }
        /** Hard cap for a shared QR, in UTF-8 bytes (audit f95122aa).
         *  Content over the cap is rejected explicitly by the caller;
         *  it is never truncated into a partial/incomplete QR.
         *  Encoding below pins error-correction level M, whose
         *  version-40 byte capacity is 2331 before the UTF-8 ECI
         *  segment, so the cap is 2300: everything at or under it
         *  encodes, everything over it is an explicit too-big
         *  error instead of passing qrShareError and then failing
         *  in the encoder. */
        const val QR_MAX_UTF8_BYTES: Int = 2300
        /** "" when [content] may be shared as QR, else "empty" or
         *  "too_big" (UTF-8 byte length over [QR_MAX_UTF8_BYTES]). */
        @JvmStatic fun qrShareError(content: String?): String {
            if (content.isNullOrBlank()) {
                return "empty"
            }
            // UTF-8 uses at least one byte per char, so a longer
            // string is certainly over the cap without allocating
            // its byte array first.
            if (content.length > QR_MAX_UTF8_BYTES) {
                return "too_big"
            }
            return if (content.toByteArray(Charsets.UTF_8).size > QR_MAX_UTF8_BYTES) {
                "too_big"
            } else {
                ""
            }
        }
        /**
         * Encode [content] as a [size]x[size] ARGB pixel array for a
         * single Bitmap.setPixels call (audit f95122aa: no
         * pixel-by-pixel loop on the UI thread; call this
         * off the UI thread). The UTF-8 CHARACTER_SET hint is always
         * set, so non-ASCII names/links are not mangled into a
         * legacy charset, and error correction is pinned to M so
         * the full [QR_MAX_UTF8_BYTES] cap really fits.
         * Throws IllegalArgumentException("empty"/"too_big"/"bad
         * size") for unshareable content — never returns a QR of
         * truncated content — and lets ZXing's WriterException
         * propagate if the payload still exceeds QR capacity.
         */
        @JvmStatic fun encodeQrPixels(content: String?, size: Int): IntArray {
            val error = qrShareError(content)
            if (error.isNotEmpty()) {
                throw IllegalArgumentException(error)
            }
            if (size <= 0 || size > 4096) {
                throw IllegalArgumentException("bad size")
            }
            val hints = EnumMap<EncodeHintType, Any?>(EncodeHintType::class.java)
            hints[EncodeHintType.CHARACTER_SET] = "UTF-8"
            hints[EncodeHintType.ERROR_CORRECTION] = ErrorCorrectionLevel.M
            val matrix: BitMatrix = QRCodeWriter().encode(
                content, BarcodeFormat.QR_CODE, size, size, hints)
            // ZXing returns at least the module count; a smaller
            // requested size scales nearest-neighbour instead of
            // throwing a size mismatch (audit v3.02).
            val pixels = IntArray(size * size)
            java.util.Arrays.fill(pixels, 0xFFFFFFFF.toInt())
            for (y in 0 until size) {
                val row = y * size
                val my = y * matrix.height / size
                for (x in 0 until size) {
                    if (matrix.get(x * matrix.width / size, my)) {
                        pixels[row + x] = 0xFF000000.toInt()
                    }
                }
            }
            return pixels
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
        @JvmStatic fun pickPreviewSize(sizes: Array<IntArray>?, screenW: Int, screenH: Int): Int {
            if ((((sizes == null) || (screenW <= 0)) || (screenH <= 0))) {
                return -(1)
            }
            var screenAspect: Double = ((Math.max(screenW, screenH)).toDouble() / Math.min(screenW, screenH))
            var bestDiff: Double = java.lang.Double.MAX_VALUE
            __loop4@ for (s in (sizes)!!) {
                if (((((s == null) || ((s)!!.size < 2)) || ((s)!![0] <= 0)) || ((s)!![1] <= 0))) {
                    continue@__loop4
                }
                var a: Double = ((Math.max((s)!![0], (s)!![1])).toDouble() / Math.min((s)!![0], (s)!![1]))
                bestDiff = Math.min(bestDiff, Math.abs((a - screenAspect)))
            }
            if ((bestDiff == java.lang.Double.MAX_VALUE)) {
                return -(1)
            }
            var best: Int = -(1)
            var bestScore: Double = java.lang.Double.MAX_VALUE
            var i____loop5: Int = 0
            __loop5@ while ((i____loop5 < (sizes)!!.size)) {
                var s: IntArray? = (sizes)!![i____loop5]
                if (((((s == null) || ((s)!!.size < 2)) || ((s)!![0] <= 0)) || ((s)!![1] <= 0))) {
                    i____loop5++
                    continue@__loop5
                }
                var a: Double = ((Math.max((s)!![0], (s)!![1])).toDouble() / Math.min((s)!![0], (s)!![1]))
                var diff: Double = Math.abs((a - screenAspect))
                if ((diff > (bestDiff + 0.08))) {
                    i____loop5++
                    continue@__loop5
                }
                var shortSide: Int = Math.min((s)!![0], (s)!![1])
                // Short side near 720; below 480 is heavily penalized.
                var score: Double = (((Math.abs((shortSide - 720)) / 720.0) + ((if ((shortSide < 480)) 2.0 else 0.0))) + diff)
                if ((score < bestScore)) {
                    bestScore = score
                    best = i____loop5
                }
                i____loop5++
            }
            return best
        }
        /**
             * SurfaceView size that covers the screen at the preview's
             * real aspect (center-crop, never stretched). rotated90 means
             * the sensor image is rotated for display (portrait phone),
             * so its displayed width/height swap.
             */
        @JvmStatic fun coverSize(screenW: Int, screenH: Int, previewW: Int, previewH: Int, rotated90: Boolean): IntArray? {
            if (((((screenW <= 0) || (screenH <= 0)) || (previewW <= 0)) || (previewH <= 0))) {
                return intArrayOf(Math.max(1, screenW), Math.max(1, screenH))
            }
            var aspect: Double = (if (rotated90) ((previewH).toDouble() / previewW) else ((previewW).toDouble() / previewH))
            // displayed w/h
            var vw: Int = screenW
            var vh: Int = (Math.round((screenW / aspect))).toInt()
            if ((vh < screenH)) {
                vh = screenH
                vw = (Math.round((screenH * aspect))).toInt()
            }
            return intArrayOf(Math.max(1, vw), Math.max(1, vh))
        }
        /** On-screen frame fraction of the short screen side. The
             *  decode rect is derived from this exact frame (audit
             *  7fac59ce): previously frame=0.72 of screen but decode=0.70
             *  of preview, ignoring cover-crop scaling. */
        const val FRAME_FRACTION: Float = 0.72f
        /** Map the centered on-screen frame to rotated-preview pixels.
             *  screen/cover are display px (cover = preview view size,
             *  centered, may overflow screen); rotW/rotH are the rotated
             *  preview dims. Returns {left, top, side} clamped inside. */
        @JvmStatic fun frameToPreview(screenW: Int, screenH: Int, coverW: Int, coverH: Int, rotW: Int, rotH: Int): IntArray? {
            var f: Int = ((Math.min(screenW, screenH) * FRAME_FRACTION)).toInt()
            var sx: Double = (if ((coverW > 0)) ((rotW).toDouble() / coverW) else (1).toDouble())
            var sy: Double = (if ((coverH > 0)) ((rotH).toDouble() / coverH) else (1).toDouble())
            var left: Int = (Math.round(((((((screenW - f)) / 2.0) - (((screenW - coverW)) / 2.0))) * sx))).toInt()
            var top: Int = (Math.round(((((((screenH - f)) / 2.0) - (((screenH - coverH)) / 2.0))) * sy))).toInt()
            var side: Int = (Math.round((f * sx))).toInt()
            side = Math.max(1, Math.min(side, Math.min(rotW, rotH)))
            left = Math.max(0, Math.min(left, (rotW - side)))
            top = Math.max(0, Math.min(top, (rotH - side)))
            return intArrayOf(left, top, side)
        }
        /** Decode exactly the mapped frame rect of a camera frame. */
        /** vc31100 name; delegates to qa rotate() which validates
         *  dims (vc31100 rotate309 crashed/padded on short data). */
        @JvmStatic fun rotate309(data: ByteArray?, width: Int, height: Int, degrees: Int): ByteArray? {
            // vc31200 semantics: invalid dims or a non-right
            // angle are null, never a padded/unrotated copy.
            if (data == null || !validDims(data.size.toLong(), width, height)) return null
            if (((degrees % 90) + 90) % 90 != 0) return null
            return rotate(data, width, height, degrees)
        }
        /** Full-frame decode fallback (vc31200): QR outside the
         *  frame rect still decodes (throttled by caller). Uses
         *  qa rotate()/rotatedDims() validation. */
        @JvmStatic fun decodeFull309(data: ByteArray?, width: Int, height: Int, degrees: Int): String? {
            if (data == null || !validDims(data.size.toLong(), width, height)) return ""
            return try {
                var rotated = rotate(data, width, height, degrees) ?: return ""
                var dims = rotatedDims(width, height, degrees)
                decodeSource(PlanarYUVLuminanceSource(rotated, dims[0], dims[1], 0, 0, dims[0], dims[1], false))
            } catch (e: Exception) { "" }
        }
        @JvmStatic fun decodeFrameRect309(`data`: ByteArray?, width: Int, height: Int, screenW: Int, screenH: Int, coverW: Int, coverH: Int, degrees: Int): String? =
            decodeFrameRect(`data`, width, height, screenW, screenH, coverW, coverH, degrees)
        @JvmStatic fun decodeFrameRect(`data`: ByteArray?, width: Int, height: Int, screenW: Int, screenH: Int, coverW: Int, coverH: Int): String? {
            return decodeFrameRect(`data`, width, height, screenW, screenH, coverW, coverH, 90)
        }
        @JvmStatic fun decodeFrameRect(`data`: ByteArray?, width: Int, height: Int, screenW: Int, screenH: Int, coverW: Int, coverH: Int, degrees: Int): String? {
            if (((`data` == null) || !(validDims(((data)!!.size).toLong(), width, height)))) {
                return ""
            }
            try {
                var rotated: ByteArray? = rotate(`data`, width, height, degrees)
                var dims: IntArray? = rotatedDims(width, height, degrees)
                var w: Int = (dims)!![0]
                var h: Int = (dims)!![1]
                var r: IntArray? = frameToPreview(screenW, screenH, coverW, coverH, w, h)
                var source: PlanarYUVLuminanceSource? = PlanarYUVLuminanceSource(rotated, w, h, (r)!![0], (r)!![1], (r)!![2], (r)!![2], false)
                return decodeSource(source)
            } catch (e: Exception) {
                return ""
            }
        }
        /** Fallback centered decode (same fraction as the frame). */
        @JvmStatic fun decodeCenter(`data`: ByteArray?, width: Int, height: Int): String? {
            return decodeCenter(`data`, width, height, 90)
        }
        @JvmStatic fun decodeCenter(`data`: ByteArray?, width: Int, height: Int, degrees: Int): String? {
            if (((`data` == null) || !(validDims(((data)!!.size).toLong(), width, height)))) {
                return ""
            }
            try {
                var rotated: ByteArray? = rotate(`data`, width, height, degrees)
                var dims: IntArray? = rotatedDims(width, height, degrees)
                var w: Int = (dims)!![0]
                var h: Int = (dims)!![1]
                var side: Int = ((Math.min(w, h) * FRAME_FRACTION)).toInt()
                var left: Int = (((w - side)) / 2)
                var top: Int = (((h - side)) / 2)
                var source: PlanarYUVLuminanceSource? = PlanarYUVLuminanceSource(rotated, w, h, left, top, side, side, false)
                return decodeSource(source)
            } catch (e: Exception) {
                return ""
            }
        }
        /** EXIF orientation -> clockwise rotation degrees to
         *  apply before gallery decode. BitmapFactory ignores
         *  EXIF, so a sideways photo/screenshot QR was decoded
         *  rotated and missed. Unknown/normal/flip-only values
         *  need no rotation for QR (mirror is handled by the
         *  decoder's own orientation search). */
        @JvmStatic fun exifRotationDegrees(orientation: Int): Int {
            return when (orientation) {
                6 -> 90
                3 -> 180
                8 -> 270
                else -> 0
            }
        }
        /** Gallery decode sample sizes to try, coarse to fine:
         *  start at the largest power-of-two sample keeping both
         *  dims <= 2048, then halve toward full resolution while
         *  the pixel count stays bounded. A small QR inside a
         *  large screenshot was downsampled away in one shot. */
        @JvmStatic fun gallerySampleSteps(width: Int, height: Int): IntArray {
            if (width <= 0 || height <= 0) return intArrayOf(1)
            var sample = 1
            while ((width / sample) > 2048 || (height / sample) > 2048) {
                sample *= 2
            }
            val steps = ArrayList<Int>()
            var s = sample
            while (true) {
                steps.add(s)
                if (s <= 1) break
                val next = s / 2
                val px = (width / next).toLong() * (height / next).toLong()
                if (px > 16L * 1024 * 1024) break
                s = next
            }
            val out = IntArray(steps.size)
            for (i in steps.indices) out[i] = steps[i]
            return out
        }
        /** Gallery dimension sanity (item 55): a crafted image
         *  header can claim absurd dimensions; decoding it must
         *  be refused before allocation, not OOM the scanner. */
        @JvmStatic fun galleryDimsOk(width: Int, height: Int): Boolean {
            if (width <= 0 || height <= 0) return false
            if (width > 20000 || height > 20000) return false
            return width.toLong() * height.toLong() <= 100L * 1024 * 1024
        }
        /** Decode a gallery image (ARGB pixels), or "" when no QR.
             *  Same pipeline as camera (P3-61): single, then
             *  multi-QR joined, then inverted (single + multi). */
        @JvmStatic fun decodePixels(pixels: IntArray?, width: Int, height: Int): String? {
            if (((pixels == null) || !(validDims(((pixels)!!.size).toLong(), width, height)))) {
                return ""
            }
            try {
                var source: RGBLuminanceSource? = RGBLuminanceSource(width, height, compositeOverWhite307(pixels))
                return decodeSource(source)
            } catch (e: Exception) {
                return ""
            }
        }
        /** Composite ARGB over white (vc30700): transparent
         *  gallery QRs premultiply to black-on-black and never
         *  decode because luminance ignores alpha. */
        @JvmStatic fun compositeOverWhite307(pixels: IntArray?): IntArray? {
            if (pixels == null) return null
            var out = IntArray(pixels.size)
            for (i in pixels.indices) {
                var px = pixels[i]
                var a = (px ushr 24) and 0xFF
                if (a == 0xFF) { out[i] = px; continue }
                var r = (((px shr 16) and 0xFF) * a + 255 * (255 - a)) / 255
                var g = (((px shr 8) and 0xFF) * a + 255 * (255 - a)) / 255
                var b = ((px and 0xFF) * a + 255 * (255 - a)) / 255
                out[i] = (0xFF shl 24) or (r shl 16) or (g shl 8) or b
            }
            return out
        }
        /** Normal decode, then inverted (white-on-black) retry: the
             *  gallery path had it, camera paths did not (audit v2.29). */
        private @JvmStatic fun decodeSource(source: com.google.zxing.LuminanceSource?): String? {
            // Multi first: a single decode would return only the
            // first code and hide the rest (P3-61).
            // batch9-50: multiple QRs in one image joined
            // (deduped, order kept), normal then inverted, so
            // camera and gallery agree (P3-61).
            for (src in listOf(source, (source)!!.invert())) {
                try {
                    var multi = com.google.zxing.multi.qrcode
                        .QRCodeMultiReader().decodeMultiple(
                            BinaryBitmap(HybridBinarizer(src)))
                    if (multi != null && multi.isNotEmpty()) {
                        var texts = multi.mapNotNull { it.text }
                            .filter { it.isNotEmpty() }.distinct()
                        if (texts.isNotEmpty()) {
                            return texts.joinToString("\n")
                        }
                    }
                } catch (ignored: Exception) {
                }
                try {
                    var r: Result? = (qrReader())!!.decodeWithState(
                        BinaryBitmap(HybridBinarizer(src)))
                    if (r != null && !(r.getText()).isNullOrEmpty()) {
                        return r.getText()
                    }
                } catch (ignored: Exception) {
                }
            }
            return ""
        }
         @JvmStatic fun sampleSizeForQr(
                w: Int, h: Int): Int {
            if (w <= 0 || h <= 0) return 1
            var sample = 1
            while (true) {
                val next = sample * 2
                val nw = w / next
                val nh = h / next
                if (Math.min(nw, nh) < 512) break
                val pixels = (w / sample).toLong() *
                    (h / sample).toLong()
                if (pixels <= 4L * 1024 * 1024) break
                sample = next
            }
            return sample
        }
        /** Decode one camera frame (NV21 luminance), or "" when no QR. */
        @JvmStatic fun decodeFrame(`data`: ByteArray?, width: Int, height: Int): String? {
            return decodeFrame(`data`, width, height, 90)
        }
        @JvmStatic fun decodeFrame(`data`: ByteArray?, width: Int, height: Int, degrees: Int): String? {
            if (((`data` == null) || !(validDims(((data)!!.size).toLong(), width, height)))) {
                return ""
            }
            try {
                var rotated: ByteArray? = rotate(`data`, width, height, degrees)
                var dims: IntArray? = rotatedDims(width, height, degrees)
                var source: PlanarYUVLuminanceSource? = PlanarYUVLuminanceSource(rotated, (dims)!![0], (dims)!![1], 0, 0, (dims)!![0], (dims)!![1], false)
                return decodeSource(source)
            } catch (e: Exception) {
                return ""
            }
        }
        /** EXIF orientation -> clockwise rotation degrees to
         *  apply before gallery decode. BitmapFactory ignores
         *  EXIF, so a sideways photo/screenshot QR was decoded
         *  rotated and missed. Unknown/normal/flip-only values
         *  need no rotation for QR (mirror is handled by the
         *  decoder's own orientation search). */
        /** Gallery decode sample sizes to try, coarse to fine:
         *  start at the largest power-of-two sample keeping both
         *  dims <= 2048, then halve toward full resolution while
         *  the pixel count stays bounded. A small QR inside a
         *  large screenshot was downsampled away in one shot. */
        /** Gallery dimension sanity (item 55): a crafted image
         *  header can claim absurd dimensions; decoding it must
         *  be refused before allocation, not OOM the scanner. */
    }
}
