package com.ali.icyng

open class V255Test {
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
        internal @JvmStatic fun read(name: String?): String? {
            __loop1@ for (base in arrayOf(".", "source", (java.lang.String.valueOf(System.getProperty("user.home")) + "/workspace/projects/icyng/source"))) {
                var f: java.io.File? = java.io.File(((base + "/app/src/main/java/com/ali/icyng/") + name))
                if ((f)!!.exists()) {
                    return String((java.nio.file.Files.readAllBytes((f)!!.toPath()))!!, charset("UTF-8"))
                }
            }
            return ""
        }
        @JvmStatic fun main(a: Array<String?>?) {
            var raw: String? = ("{\"remarks\":\"x\",\"inbounds\":[{\"tag\":\"in\"}]," + "\"outbounds\":[{\"tag\":\"out\",\"protocol\":\"freedom\"}]}")
            var p: Profile? = Profile()
            (p)!!.protocol = "custom"
            (p)!!.name = "x"
            ((p)!!.params)!!.put("rawConfig", raw)
            ((p)!!.params)!!.put("customKind", "mitm")
            ((p)!!.params)!!.put("customVariant", "fragA")
            ((p)!!.params)!!.put("coreMinVersion", "26.11.23")
            var f: ManualProfile.Fields? = ManualProfile.fromProfile(p)
            check("custom-raw-in-credential", (raw)!!.equals((f)!!.credential))
            check("custom-derived-extras-preserved", ((!(((f)!!.extraParams)!!.containsKey("rawConfig")) && "mitm".equals(((f)!!.extraParams)!!.`get`("customKind"))) && "26.11.23".equals(((f)!!.extraParams)!!.`get`("coreMinVersion"))))
            // Edited credential wins over stale extraParams copy.
            var e: ManualProfile.Fields? = ManualProfile.Fields()
            (e)!!.protocol = "custom"
            (e)!!.name = "y"
            (e)!!.credential = (raw)!!.replace("\"x\"", "\"y\"")
            ((e)!!.extraParams)!!.put("rawConfig", raw)
            check("custom-edit-wins", (ManualProfile.build(e))!!.contains("\"y\""))
            var bad: ManualProfile.Fields? = ManualProfile.Fields()
            (bad)!!.protocol = "custom"
            (bad)!!.credential = "{}"
            check("custom-error-rawconfig", ((ManualProfile.validate(bad))!!.contains("rawConfig") && !((ManualProfile.validate(bad))!!.contains("credential"))))
            var shallow: ManualProfile.Fields? = ManualProfile.Fields()
            (shallow)!!.protocol = "custom"
            (shallow)!!.credential = "{\"inbounds\":[1],\"outbounds\":[{}]}"
            check("custom-validate-shape", (ManualProfile.validate(shallow))!!.contains("rawConfig"))
            var noname: ManualProfile.Fields? = ManualProfile.Fields()
            (noname)!!.protocol = "custom"
            (noname)!!.name = ""
            (noname)!!.credential = raw
            check("custom-name-cleared", !((ManualProfile.build(noname))!!.contains("remarks")))
            var svc: String? = read("IcyVpnService.kt")
            check("notif-english-locale", (((((svc)!!.contains("var lc: android.content.Context? = L10n.wrapEnglish(this)") && (svc)!!.contains("R.string.notif_connected_title")) && (svc)!!.contains("(lc)!!.getString(R.string.notif_stop)")) && (svc)!!.contains("Notification.Builder(lc, channelId)")) && (svc)!!.contains("R.string.notif_proxy")))
            var main: String? = read("MainActivity.kt")
            check("advanced-header-not-orphan", (((((main)!!.contains("var advHead: LinearLayout?") && (main)!!.contains("(advHead)!!.setVisibility(")) && (main)!!.contains("(vis)!!.contains(\"mux\")")) && (main)!!.contains("(fetchCert)!!.setTag(\"fetchCert\")")) && (main)!!.contains("(keep)!!.credential =")))
            // SOCKS auth downgrade refused.
            var downgrade: Boolean = false
            try {
                Health.socksHandshake(java.io.ByteArrayInputStream(byteArrayOf((5).toByte(), (0).toByte())), java.io.ByteArrayOutputStream(), "u", "p", "example.com", 443)
            } catch (ex2: java.io.IOException) {
                downgrade = true
            }
            check("socks-auth-downgrade-refused", downgrade)
            var rel: Updater.Release? = Updater.Release()
            var a64: Updater.Asset? = Updater.Asset()
            (a64)!!.name = "IcyNG-v2.55-x86_64-release-signed.apk"
            var ax: Updater.Asset? = Updater.Asset()
            (ax)!!.name = "IcyNG-v2.55-x86-release-signed.apk"
            ((rel)!!.assets)!!.add(a64)
            ((rel)!!.assets)!!.add(ax)
            check("updater-x86-token", (Updater.selectAsset(rel, "x86") == ax))
            var health: String? = read("Health.kt")
            check("probe-sni-ip-guard", (health)!!.contains("Auth downgrade refused"))
            (System.out)!!.println((((("V255Test: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
