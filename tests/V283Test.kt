package com.ali.icyng

import java.util.*

open class V283Test {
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
        internal @JvmStatic fun read(n: String?): String? {
            return String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`(("app/src/main/java/com/ali/icyng/" + n))))!!, charset("UTF-8"))
        }
        @JvmStatic fun main(a: Array<String?>?) {
            var wp: String? = read("IcyWidgetProvider.kt")
            check("widget-no-config", (!(wp)!!.contains("widget_config") && !(wp)!!.contains("configName")))
            check("widget-active-connecting", ((wp)!!.contains("ST_CONNECTING") && !(wp)!!.contains("activeName")))
            check("widget-action-desc", ((wp)!!.contains("widget_disconnect") && (wp)!!.contains("widget_connect")))
            __loop1@ for (lay in arrayOf("widget_icyng.xml", "widget_icyng.xml")) {
                var l: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`(("app/src/main/res/layout/" + lay))))!!, charset("UTF-8"))
                check(("layout-center-" + lay), ((l)!!.contains("gravity=\"center_vertical\"") && (l)!!.contains("@string/app_name")))
            }
            var svc: String? = read("IcyVpnService.kt")
            check("region-restart-clear", (svc)!!.contains("restart never stale"))
            check("region-enforce-toggle-off", (svc)!!.contains("|| !((expectedExitRegion)!!.isEmpty())"))
            var bad: Profile? = Profile.parse("vless://33333333-3333-4333-8333-333333333333@example.com:443?type=xhttp&security=tls&mode=bogus#xh")
            check("xhttp-mode-invalid", ((bad != null) && ((bad)!!.connectability())!!.equals("unsupported:xhttp-mode")))
            var js: String? = "{\"remarks\":\"x\",\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"address\":\"example.com\",\"port\":443,\"id\":\"33333333-3333-4333-8333-333333333333\"},\"streamSettings\":{\"network\":\"xhttp\",\"security\":\"tls\",\"xhttpSettings\":{\"path\":\"/xh\",\"mode\":\"stream-one\",\"downloadSettings\":{\"address\":\"dl.example.net\",\"port\":8443}}}}]}"
            var ps: MutableList<Profile?>? = Profile.parseJsonImport(js)
            check("xhttp-download-sibling", (!((ps)!!.isEmpty()) && (((ps)!!.`get`(0))!!.connectability())!!.equals("unsupported:xhttp-download")))
            var api: Profile? = Profile()
            ((api)!!.params)!!.put("fragment", "1")
            check("warp-fragment-wg-no", !((AetherEngine.registerArgs("wg", "/native", api))!!.contains("--fragment")))
            check("warp-fragment-masque", (AetherEngine.registerArgs("masque", "/native", api))!!.contains("--fragment"))
            check("ua-current", (Subscription.DEFAULT_USER_AGENT)!!.equals("IcyNG/2.88"))
            (System.out)!!.println((((("V283: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
