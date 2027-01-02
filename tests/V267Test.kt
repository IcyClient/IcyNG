package com.ali.icyng

open class V267Test {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(n: String?, c: Boolean) {
            if (c) {
                passed++
                (System.out)!!.println(("PASS " + n))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + n))
            }
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // SOCKS upstream mitigation: random ephemeral-range ports,
            // never fixed/avoided ports (auth still absent upstream).
            var avoid: MutableSet<Int?>? = java.util.HashSet<Int?>(java.util.Arrays.asList(40000, 45000, 50000))
            var range: Boolean = true
            var excl: Boolean = true
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 50)) {
                var p: Int = AetherEngine.allocateSessionPort(avoid)
                if (((p < 32768) || (p > 60999))) {
                    range = false
                }
                if (((((avoid)!!.contains(p) || (p == 1819)) || (p == 1821)) || (p == 10808))) {
                    excl = false
                }
                i____loop1++
            }
            check("socks-random-ephemeral-range", range)
            check("socks-random-excludes-fixed-avoided", excl)
            // Scan conflict is explicit in code, no settled attribution.
            var src: java.nio.`file`.Path? = java.nio.file.Paths.`get`("app/src/main/java/com/ali/icyng/AetherEngine.kt")
            if (!(java.nio.file.Files.exists(src))) {
                src = java.nio.file.Paths.`get`(System.getProperty("user.home"), "workspace/projects/icyng/source/app/src/main/java/com/ali/icyng/AetherEngine.kt")
            }
            var code: String? = String((java.nio.file.Files.readAllBytes(src))!!, charset("UTF-8"))
            check("scan-pattng-like", (code)!!.contains("PattNG scan gate"))
            check("scan-no-owner-attribution", !((code)!!.contains("set aside\n        // by the owner")))
            // Hev TUN: no binary/UI claimed; TUN is core-based.
            var man: java.nio.`file`.Path? = ((((((src)!!.getParent())!!.getParent())!!.getParent())!!.getParent())!!.getParent())!!.resolve("AndroidManifest.xml")
            var manifest: String? = String((java.nio.file.Files.readAllBytes(man))!!, charset("UTF-8"))
            check("no-hev-service-claimed", !(((manifest)!!.lowercase(java.util.Locale.getDefault()))!!.contains("hev")))
            check("psiphon-present-unchanged", (code)!!.contains("libpsiphon.so"))
            // Audit 7fac59ce: share sheet separate from copy, copy cap,
            // QR frame/decode alignment.
            var main: java.nio.`file`.Path? = ((src)!!.getParent())!!.resolve("MainActivity.kt")
            var ma: String? = String((java.nio.file.Files.readAllBytes(main))!!, charset("UTF-8"))
            check("share-sheet-not-copy", (((ma)!!.contains("shareText((p)!!.name, shareLink(p))") && (ma)!!.contains("shareText((p)!!.name, StoreData.profileJson(p))")) && (ma)!!.contains("shareText((sub)!!.displayTitle(), (sub)!!.url)")))
            check("copy-cap-and-real-result", (((ma)!!.contains("const val COPY_MAX_CHARS: Int = 200000") && (ma)!!.contains("copy_failed")) && !((ma)!!.contains("catch (ignored: Throwable) {\n        }\n        toast(getString(R.string.copied))"))))
            var r: IntArray? = QrDecode.frameToPreview(1080, 2340, 1080, 2340, 1080, 2340)
            check("qr-frame-aligned-nocrop", (((r)!![2] == ((1080 * QrDecode.FRAME_FRACTION)).toInt()) && (Math.abs(((r)!![0] - (((1080 - (r)!![2])) / 2))) <= 1)))
            var c: IntArray? = QrDecode.frameToPreview(1080, 2340, 1755, 2340, 1440, 1920)
            check("qr-frame-aligned-covercrop", (((((((c)!![2] > 0) && ((c)!![0] >= 0)) && ((c)!![1] >= 0)) && (((c)!![0] + (c)!![2]) <= 1440)) && (((c)!![1] + (c)!![2]) <= 1920)) && (Math.abs(((c)!![2] - (Math.round((((1080 * QrDecode.FRAME_FRACTION) * 1440.0) / 1755))).toInt())) <= 1)))
            (System.out)!!.println((((("V267Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
