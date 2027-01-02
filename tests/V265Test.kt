package com.ali.icyng

open class V265Test {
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
            var icon: java.nio.`file`.Path? = java.nio.file.Paths.`get`("app/src/main/res/drawable/ic_stat_icyng_updown.xml")
            if (!(java.nio.file.Files.exists(icon))) {
                icon = java.nio.file.Paths.`get`(System.getProperty("user.home"), "workspace/projects/icyng/source/app/src/main/res/drawable/ic_stat_icyng_updown.xml")
            }
            var xml: String? = String((java.nio.file.Files.readAllBytes(icon))!!, charset("UTF-8"))
            check("status-icon-24dp", ((xml)!!.contains("android:width=\"24dp\"") && (xml)!!.contains("android:viewportWidth=\"24\"")))
            check("status-icon-icy-identity", (xml)!!.contains("#FFFFFFFF"))
            check("status-icon-bypass-mark", (xml)!!.contains("M 19.5 10.5"))
            check("status-icon-single-colour", ((((xml)!!.replace("#00000000", ""))!!.indexOf("#00") < 0) && (((java.util.regex.Pattern.compile("#FFFFFFFF").split((xml)!!))!!.size - 1) >= 2)))
            check("allowinsecure-per-profile", (!((StoreData.allowInsecureKey("a"))!!.equals(StoreData.allowInsecureKey("b"))) && (StoreData.allowInsecureKey("a"))!!.startsWith("allowInsecureProfile:")))
            check("allowinsecure-not-backed-up", !(StoreData.backupSettingAllowed(StoreData.allowInsecureKey("a"))))
                        var naive: Profile? = Profile.parse("naive+https://user:pass@example.com:443#n")
            check("naive-removed", naive == null)
            var aether: Profile? = Profile.parse(AetherEditor.SAMPLE_LINK)
            check("aether-needs-engine", ((aether != null) && XrayConfig.needsEngine(aether)))
            var en: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`((((icon)!!.getParent())!!.getParent())!!.toString(), "values/strings.xml")))!!, charset("UTF-8"))
            check("lan-auth-text", ((en)!!.contains("Username and password are required") && !((en)!!.contains("No username or password"))))
            check("widget-tiers-proportional", (((((Health.widgetTier(110, 40) == 0) && (Health.widgetTier(280, 140) == 1)) && (Health.widgetTier(280, 180) == 2)) && (Health.widgetTier(420, 320) == 2)) && (Health.widgetTier(150, 220) == 0)))
            var res: java.nio.`file`.Path? = ((icon)!!.getParent())!!.getParent()
            var wl: String? = String((java.nio.file.Files.readAllBytes((res)!!.resolve("layout/widget_icyng.xml")))!!, charset("UTF-8"))
            var ws: String? = String((java.nio.file.Files.readAllBytes((res)!!.resolve("layout/widget_icyng.xml")))!!, charset("UTF-8"))
            check("widget-icy-graphics", (((((wl)!!.contains("@mipmap/ic_launcher") && (ws)!!.contains("@mipmap/ic_launcher")) && (wl)!!.contains("widget_conn_icon")) && (wl)!!.contains("@drawable/widget_bg_red")) && (ws)!!.contains("@drawable/widget_bg_red")))
            var main: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`(((((icon)!!.getParent())!!.getParent())!!.getParent())!!.toString(), "java/com/ali/icyng/MainActivity.kt")))!!, charset("UTF-8"))
            check("home-traffic-redesign-details", (((((main)!!.contains("var statRows: Array<IntArray>? = arrayOf(intArrayOf(0, 1), intArrayOf(2, 3), intArrayOf(4))") && (main)!!.contains("statDetail")) && (main)!!.contains("directDownSpeed")) && (main)!!.contains("R.string.stat_exit")) && (main)!!.contains("trafficIcon")))
            (System.out)!!.println((((("V265Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
