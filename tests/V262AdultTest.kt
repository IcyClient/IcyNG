package com.ali.icyng

open class V262AdultTest {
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
            // +18 preset: real geosite category, block action
            var adult: Routing.Rule? = Routing.presetAdultBlock()
            check("adult-action-block", (Routing.ACTION_BLOCK)!!.equals((adult)!!.action))
            check("adult-geosite-porn", ((adult)!!.domains)!!.contains("geosite:category-porn"))
            check("adult-valid", (Routing.validate(adult))!!.isEmpty())
            // Normal config: on -> rule present before final proxy rule;
            // off -> absent.
            var p: Profile? = Profile.parse("vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=tls#t")
            var on: XrayConfig.Options? = XrayConfig.Options()
            (on)!!.blockAdult = true
            var cfgOn: String? = XrayConfig.build(p, on)
            var iAdult: Int = (cfgOn)!!.indexOf("geosite:category-porn")
            var iFinal: Int = (cfgOn)!!.lastIndexOf("\"outboundTag\":\"proxy\"")
            check("adult-on-in-config", ((iAdult >= 0) && (iAdult < iFinal)))
            check("adult-on-block-firewall", ((cfgOn)!!.contains("\"protocol\":\"direct\"") && (cfgOn)!!.contains("\"firewall\"")))
            var off: XrayConfig.Options? = XrayConfig.Options()
            (off)!!.blockAdult = false
            check("adult-off-absent", !((XrayConfig.build(p, off))!!.contains("category-porn")))
            // Adult wins over Iran-direct (block rule first).
            var both: XrayConfig.Options? = XrayConfig.Options()
            (both)!!.blockAdult = true
            (both)!!.iranBypass = true
            var cfgBoth: String? = XrayConfig.build(p, both)
            var routingBoth: String? = (cfgBoth)!!.substring((cfgBoth)!!.indexOf("\"routing\""))
            check("adult-before-iran", (((routingBoth)!!.indexOf("category-porn") >= 0) && ((routingBoth)!!.indexOf("category-porn") < (routingBoth)!!.indexOf("geosite:category-ir"))))
            // Options copy carries the toggle (pool/chain copies).
            check("adult-copy", (XrayConfig.shallowCopy(on))!!.blockAdult)
            // Custom config: injected at head, block firewall outbound added,
            // no duplicate on rebuild, absent when off.
            var custom: Profile? = Profile()
            (custom)!!.protocol = "custom"
            ((custom)!!.params)!!.put("rawConfig", ((("{\"outbounds\":[{\"tag\":\"proxy\"," + "\"protocol\":\"freedom\",\"streamSettings\":{\"finalMask\":") + "{\"tcp\":[{\"type\":\"fragment\"}]}}}],") + "\"routing\":{\"rules\":[]}}"))
            var cOn: String? = XrayConfig.build(custom, on)
            check("adult-custom-injected", ((cOn)!!.contains("geosite:category-porn") && (cOn)!!.contains("firewall")))
            check("adult-custom-before-iran", (!((cOn)!!.contains("geosite:category-ir")) || ((cOn)!!.indexOf("category-porn") < (cOn)!!.indexOf("geosite:category-ir"))))
            check("adult-custom-off-absent", !((XrayConfig.build(custom, off))!!.contains("category-porn")))
            // Toggle UI: Apps tab card + fa/en strings, default off key.
            var main: String? = res("/app/src/main/java/com/ali/icyng/MainActivity.kt")
            check("adult-apps-tab", ((main)!!.contains("adultBlockCard()") && (main)!!.contains("\"blockAdult\", false")))
            check("adult-string-en", (res("/app/src/main/res/values/strings.xml"))!!.contains("Block +18 sites"))
            check("adult-string-fa", (res("/app/src/main/res/values-fa/strings.xml"))!!.contains("مسدودسازی سایت‌های +18"))
            // Backup whitelist carries it; import cannot force it on
            // beyond the user's own backup value.
            check("adult-backup-key", (res("/app/src/main/java/com/ali/icyng/StoreData.kt"))!!.contains("\"blockAdult\""))
            // Reference scan: turbo default (log), no off mode.
            check("scan-default-balanced", "balanced".equals(AetherEditor.Fields().scan))
            check("scan-modes-no-off", !((java.util.Arrays.asList(*(AetherEditor.SCAN_MODES)!!))!!.contains("off")))
            var ae: Profile? = Profile.parse("aether://?protocol=masque#t")
            check("scan-missing-balanced", "balanced".equals((AetherEditor.fromProfile(ae))!!.scan))
            // Apps & Routing tab: iran/ads/adult toggles there,
            // not in Settings; tab renamed fa/en.
            var main2: String? = main
            check("toggles-in-apps-tab", (((main2)!!.contains("adultBlockCard()") && ((main2)!!.indexOf("\"iranBypass\"") > (main2)!!.indexOf("View adultBlockCard()"))) && ((main2)!!.indexOf("\"blockAds\"") > (main2)!!.indexOf("View adultBlockCard()"))))
            check("tab-renamed-fa", (res("/app/src/main/res/values-fa/strings.xml"))!!.contains("برنامه‌ها و مسیریابی"))
            check("tab-renamed-en", (res("/app/src/main/res/values/strings.xml"))!!.contains("Apps &amp; Routing"))
            check("tab-label-autoshrink", (main2)!!.contains("setAutoSizeTextTypeUniformWithConfiguration"))
            check("root-note-gone", (!((main2)!!.contains("set_root_note")) && !((res("/app/src/main/res/values/strings.xml"))!!.contains("set_root_note"))))
            check("best-text-gone", !((res("/app/src/main/res/values/strings.xml"))!!.contains("the best is written")))
            // Notify-only: dead in-app-install helpers are gone.
            check("signer-helper-removed", Updater::class.java.methods.none { it.name == "sameSigner" })
            check("archive-helper-removed", Updater::class.java.methods.none { it.name == "archiveAcceptable" })
            check("cert-hash", ((Updater.certSha256Hex("x".toByteArray(charset("UTF-8"))))!!.length == 64))
            check("updater-notify-only", ((main2)!!.contains("openUpdateReleasePage")) && !((main2)!!.contains("downloadAndInstallUpdate")))
            check("install-check-in-source", (res("/docs/INSTALL-CHECK.md"))!!.contains("apksigner"))
            check("flap-backoff-never-stop", ((((Health.flapBackoffMs(0) == (0).toLong()) && (Health.flapBackoffMs(2) == (0).toLong())) && (Health.flapBackoffMs(3) == 30000L)) && (Health.flapBackoffMs(10) == 240000L)))
            check("flap-no-auto-disconnect", !((res("/app/src/main/java/com/ali/icyng/IcyVpnService.kt"))!!.contains("log_flap_guard")))
            // Audit: invalid endpoint never counts as fixed.
            var bad: Profile? = Profile.parse("aether://?protocol=masque#t")
            ((bad)!!.params)!!.put("peer", "-x")
            check("endpoint-dash-invalid", (!(AetherEngine.hasFixedEndpoint(bad)) && AetherEngine.needsManualScan(bad)))
            var good: Profile? = Profile.parse("aether://?protocol=masque#t")
            ((good)!!.params)!!.put("peer", "1.2.3.4:443")
            check("endpoint-valid-fixed", AetherEngine.hasFixedEndpoint(good))
            // Version order in GitHub feed, stable skips pre.
            var atom: String? = (("<link href=\"https://github.com/IcyClient/IcyNG/releases/tag/v2.62\"/>" + "<link href=\"https://github.com/IcyClient/IcyNG/releases/tag/v2.9\"/>") + "<link href=\"https://github.com/IcyClient/IcyNG/releases/tag/v2.63-beta1\"/>")
            check("github-version-order", ("v2.63-beta1".equals(Updater.tagFromAtom(atom, true)) && "v2.62".equals(Updater.tagFromAtom(atom, false))))
            check("github-version-numeric", ((Updater.compareVersions("2.62", "2.9") > 0) && (Updater.compareVersions("2.62", "2.62-beta1") > 0)))
            // Asset selection deterministic.
            var rel: Updater.Release? = Updater.Release()
            __loop2@ for (n in arrayOf("IcyNG-v2.62-lite.apk", "IcyNG-v2.62.apk", "IcyNG-v2.62-arm64-v8a_.apk")) {
                var `as`: Updater.Asset? = Updater.Asset()
                (`as`)!!.name = n
                ((rel)!!.assets)!!.add(`as`)
            }
            check("asset-plain-exact", "IcyNG-v2.62.apk".equals((Updater.selectAsset(rel, ""))!!.name))
            check("asset-mixed-sep", "IcyNG-v2.62-arm64-v8a_.apk".equals((Updater.selectAsset(rel, "arm64-v8a"))!!.name))
            // PattNG-only Aether params.
            var af: AetherEditor.Fields? = AetherEditor.Fields()
            (af)!!.protocol = "masque"
            (af)!!.sni = "x.example.com"
            (af)!!.ech = true
            (af)!!.obfuscation = "gfw"
            (af)!!.exitNode = "someid"
            (af)!!.decoySni = "y.example.com"
            (af)!!.dnsInside = false
            (af)!!.psiphonBundled = false
            (af)!!.psiphonTacticsMode = "off"
            (af)!!.handshakePsiphon = true
            (af)!!.handshakeRegion = "us"
            (af)!!.dialMode = "oob.0"
            (af)!!.exitFinalMask = "{\"tcp\":[]}"
            ((af)!!.extra)!!.put("masque_sni", "z.example.com")
            var ap: Profile? = AetherEditor.toProfile(af, null)
            // v3.04: six explicit editor fields persist (owner
            // removal vs persistence conflict, reported); the
            // PattNG aliases still normalize.
            var clean: Boolean = ((ap)!!.params)!!.containsKey("masque_sni")
                && ((ap)!!.params)!!.containsKey("ech")
                && ((ap)!!.params)!!.containsKey("exit_node")
                && ((ap)!!.params)!!.containsKey("dns_inside")
            check("aether-pattng-only", (((clean && "US".equals((ap)!!.`param`("handshake_via"))) && "oob.0".equals((ap)!!.`param`("dialMode"))) && ((ap)!!.params)!!.containsKey("finalMask")))
            var mainSrc: String? = res("/app/src/main/java/com/ali/icyng/MainActivity.kt")
            check("aether-ui-extras-gone", (((!((mainSrc)!!.contains("aeChooser(box, R.string.ae_obfuscation"))) && !((mainSrc)!!.contains("R.string.ae_dns_inside, 0"))) && (mainSrc)!!.contains("WARP_KEY_MODES")))
            (System.out)!!.println((((("V262AdultTest " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
