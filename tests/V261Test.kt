package com.ali.icyng

open class V261Test {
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
        internal @JvmStatic fun res(path: String?): String? {
            __loop1@ for (base in arrayOf(".", "source", (java.lang.String.valueOf(System.getProperty("user.home")) + "/workspace/projects/icyng/source"))) {
                var f: java.io.File? = java.io.File((base + path))
                if ((f)!!.exists()) {
                    return String((java.nio.file.Files.readAllBytes((f)!!.toPath()))!!, charset("UTF-8"))
                }
            }
            return ""
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // v2.97: fa notification strings are Persian, not English.
            var en: String? = res("/app/src/main/res/values/strings.xml")
            check("values-notif-disconnect", (en)!!.contains("<string name=\"notif_stop\">Stop</string>"))
            check("values-notif-restart", (en)!!.contains("<string name=\"notif_restart\">Restart service</string>"))
            check("values-notif-connected", (en)!!.contains("IcyNG — Connected"))
            check("values-notif-connecting-short", (en)!!.contains("IcyNG — Connecting…"))
            check("values-notif-proxy-direct", ((en)!!.contains(">Proxy<") && (en)!!.contains(">Direct<")))
            var fa: String? = res("/app/src/main/res/values-fa/strings.xml")
            check("values-fa-notif-disconnect", (fa)!!.contains("<string name=\"notif_stop\">توقف</string>"))
            check("values-fa-notif-restart", (fa)!!.contains("راه‌اندازی دوبارهٔ سرویس"))
            check("values-fa-notif-connected", (fa)!!.contains("IcyNG — متصل"))
            check("values-fa-notif-connecting-short", (fa)!!.contains("IcyNG — در حال اتصال…"))
            check("values-fa-notif-proxy-direct", ((fa)!!.contains(">پروکسی<") && (fa)!!.contains(">مستقیم<")))
            (System.out)!!.println((((("V261Test " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
