package com.ali.icyng

open class V263Test {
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
            // scan bounded rounds (v2.64 audit supersedes no-cap)
            var s: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            check("scan-single-session", !((s)!!.enoughCandidates(1)))
            (s)!!.record("1.2.3.4:443", (10).toLong())
            check("scan-has-result", (s)!!.hasResult())
            // zone endpoint
            var z: Array<String?>? = AetherEditor.splitScannedEndpoint("[fe80::1%wlan0]:443")
            check("zone-endpoint", (((z != null) && ((z)!![0])!!.equals("fe80::1")) && ((z)!![1])!!.equals("443")))
            // version +build
            check("version-plus", (Updater.compareVersions("v2.6.3+99", "v2.6.4") < 0))
            // asset lite rejected, plain beta accepted
            var r: Updater.Release? = Updater.Release()
            var lite: Updater.Asset? = Updater.Asset()
            (lite)!!.name = "IcyNG-v2.63-arm64-v8a-lite.apk"
            ((r)!!.assets)!!.add(lite)
            var plain: Updater.Asset? = Updater.Asset()
            (plain)!!.name = "IcyNG-v2.63-beta.apk"
            ((r)!!.assets)!!.add(plain)
            var sel: Updater.Asset? = Updater.selectAsset(r, "arm64-v8a")
            check("asset-lite-rejected", (sel == plain))
            // adult before custom direct + sniffing forced
            var p: Profile? = Profile.parse("vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=tls#t")
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.blockAdult = true
            (o)!!.sniffingEnabled = false
            var custom: Routing.Rule? = Routing.Rule()
            (custom)!!.enabled = true
            (custom)!!.action = Routing.ACTION_DIRECT
            ((custom)!!.domains)!!.add("domain:example.com")
            (o)!!.customRules = java.util.Arrays.asList(custom)
            var cfg: String? = XrayConfig.build(p, o)
            check("adult-before-custom", (((cfg)!!.indexOf("category-porn") >= 0) && ((cfg)!!.indexOf("category-porn") < (cfg)!!.lastIndexOf("domain:example.com")))) // R3-31 DNS copy first
            check("adult-sniffing-forced", (cfg)!!.contains("\"sniffing\":{\"enabled\":true"))
            // socks incomplete creds / bad port
            var threw: Boolean = false
            try {
                Health.socksHandshake(java.io.ByteArrayInputStream(ByteArray(0)), java.io.ByteArrayOutputStream(), "u", "", "example.com", 443)
            } catch (e: Exception) {
                threw = true
            }
            check("socks-incomplete-creds", threw)
            threw = false
            try {
                Health.socksHandshake(java.io.ByteArrayInputStream(ByteArray(0)), java.io.ByteArrayOutputStream(), "", "", "example.com", 70000)
            } catch (e: Exception) {
                threw = true
            }
            check("socks-bad-port", threw)
            (System.out)!!.println((((("V263Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
