package com.ali.icyng

open class V260Test {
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
        internal @JvmStatic fun rel(vararg names: String?): Updater.Release? {
            var r: Updater.Release? = Updater.Release()
            __loop1@ for (n in (names)!!) {
                var a: Updater.Asset? = Updater.Asset()
                (a)!!.name = n
                (a)!!.url = ("https://github.com/x/" + n)
                ((r)!!.assets)!!.add(a)
            }
            return r
        }
        @JvmStatic fun main(a: Array<String?>?) {
            check("installed-arm64", "arm64-v8a".equals(Updater.installedVariant("/data/app/x/lib/arm64")))
            check("installed-arm64-full", "arm64-v8a".equals(Updater.installedVariant("/data/app/x/lib/arm64-v8a")))
            check("installed-arm", "armeabi-v7a".equals(Updater.installedVariant("/data/app/x/lib/arm")))
            check("installed-x86", "x86".equals(Updater.installedVariant("/data/app/x/lib/x86")))
            check("installed-unknown", "".equals(Updater.installedVariant("/data/app/x/lib")))
            var r: Updater.Release? = rel("IcyNG-v2.60-x86.apk", "IcyNG-v2.60-arm64-v8a.apk", "IcyNG-v2.60.apk", "IcyNG-v2.60-arm64-v8a.apk.sig", "public-key.asc")
            check("same-variant-arm64", "IcyNG-v2.60-arm64-v8a.apk".equals((Updater.selectAssetForInstalled(r, "arm64-v8a", arrayOf("arm64-v8a", "armeabi-v7a")))!!.name))
            check("device-abi-x86-not-x64", "IcyNG-v2.60-x86.apk".equals((Updater.selectAssetForInstalled(r, "", arrayOf("x86")))!!.name))
            check("universal-versioned-name", "IcyNG-v2.60.apk".equals((Updater.selectAssetForInstalled(r, "", arrayOf("mips")))!!.name))
            var onlyUniversal: Updater.Release? = rel("IcyNG-v2.60.apk")
            check("only-universal", "IcyNG-v2.60.apk".equals((Updater.selectAssetForInstalled(onlyUniversal, "arm64-v8a", arrayOf("arm64-v8a")))!!.name))
            (System.out)!!.println((((("V260Test " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
