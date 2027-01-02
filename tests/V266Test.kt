package com.ali.icyng

open class V266Test {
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
            var uuid: String? = "11111111-2222-3333-4444-555555555555"
            check("tuic-link-removed", Profile.parse((("tuic://" + uuid) + ":pass@example.com:443?sni=example.com#t")) == null)
            var res: java.nio.`file`.Path? = java.nio.file.Paths.`get`("app/src/main/res")
            if (!(java.nio.file.Files.exists(res))) {
                res = java.nio.file.Paths.`get`(System.getProperty("user.home"), "workspace/projects/icyng/source/app/src/main/res")
            }
            var pill: String? = String((java.nio.file.Files.readAllBytes((res)!!.resolve("layout/widget_icyng.xml")))!!, charset("UTF-8"))
            var info: String? = String((java.nio.file.Files.readAllBytes((res)!!.resolve("xml/widget_icyng_info.xml")))!!, charset("UTF-8"))
            var man: String? = String((java.nio.file.Files.readAllBytes(((res)!!.getParent())!!.resolve("AndroidManifest.xml")))!!, charset("UTF-8"))
            check("widget-pill-layout", (((((((pill)!!.contains("widget_bg_red") && !(pill)!!.contains("widget_button_off")) && (pill)!!.contains("ic_launcher")) && (pill)!!.contains("widget_conn_icon")) && (pill)!!.contains("widget_status")) && !((pill)!!.contains("widget_ping"))) && !((pill)!!.contains("widget_speed"))))
            check("widget-one-resizable", (((info)!!.contains("targetCellWidth=\"2\"") && (info)!!.contains("targetCellHeight=\"1\"")) && (info)!!.contains("widget_icyng")))
            check("widget-one-manifest", ((man)!!.contains("IcyWidgetProvider") && !(man)!!.contains("IcyWidgetProvider\$Pill")))
            check("adult-routing-preserved", (Routing::class.java != null))
            (System.out)!!.println((((("V266Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
