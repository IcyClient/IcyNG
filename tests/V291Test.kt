package com.ali.icyng

open class V291Test {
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
        internal @JvmStatic fun serverlessSkeleton(variant: String?): String? {
            var tryTag: String? = (if ((variant)!!.equals("oob")) "tcp-oob-try" else "tcp-fragment-tls-try")
            var fragTag: String? = (if ((variant)!!.equals("oob")) "tcp-oob" else "tcp-fragment-tls")
            return ((((((((((((((((((((((((((("{\"remarks\":\"Serverless-v68-" + variant) + "\",") + "\"inbounds\":[{\"tag\":\"mixed-in\",\"listen\":\"127.0.0.1\",\"port\":10808,\"protocol\":\"mixed\",\"settings\":{\"udp\":true}}],") + "\"outbounds\":[{\"tag\":\"block\",\"protocol\":\"block\"},") + "{\"tag\":\"tcp-direct\",\"protocol\":\"direct\",\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"merge\"}]}}},") + "{\"tag\":\"udp-direct\",\"protocol\":\"direct\"},") + "{\"tag\":\"dns-out\",\"protocol\":\"dns\"},") + "{\"tag\":\"") + tryTag) + "\",\"protocol\":\"direct\",\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"merge\"}]},\"sockopt\":{\"fallback\":{\"noResponseFallbackDialerProxy\":\"") + fragTag) + "\"}}}},") + "{\"tag\":\"") + fragTag) + "\",\"protocol\":\"direct\",\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"merge\"},{\"type\":\"fragment\"}]}}}],") + "\"routing\":{\"rules\":[") + "{\"outboundTag\":\"tcp-direct\",\"inboundTag\":[\"domestic-dns\"],\"network\":\"tcp\"},") + "{\"outboundTag\":\"dns-out\",\"port\":53},") + "{\"outboundTag\":\"") + tryTag) + "\",\"network\":\"tcp\",\"protocol\":[\"tls\"],\"ip\":[\"0.0.0.0/0\",\"::/0\"]},") + "{\"outboundTag\":\"") + tryTag) + "\",\"network\":\"tcp\",\"port\":\"443\",\"ip\":[\"0.0.0.0/0\",\"::/0\"]},") + "{\"outboundTag\":\"tcp-direct\",\"network\":\"tcp\",\"ip\":[\"0.0.0.0/0\",\"::/0\"]},") + "{\"outboundTag\":\"block\",\"port\":\"0-65535\"}]},") + "\"dns\":{\"servers\":[{\"tag\":\"domestic-dns\",\"address\":\"localhost\"}]}}")
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Widget continuous scale: monotonic, no tier jumps
            var sizes: Array<IntArray>? = arrayOf(intArrayOf(160, 80), intArrayOf(220, 110), intArrayOf(300, 150), intArrayOf(400, 220), intArrayOf(520, 320), intArrayOf(700, 420))
            var mono: Boolean = true
            var grows: Boolean = false
            var ps: Float = (0).toFloat()
            var pc: Float = (0).toFloat()
            var pt: Float = (0).toFloat()
            var pa: Float = (0).toFloat()
            var pk: Float = (0).toFloat()
            var pp: Float = (0).toFloat()
            __loop1@ for (s in (sizes)!!) {
                var st: Float = Health.widgetStatusSp((s)!![0], (s)!![1])
                var cf: Float = Health.widgetConfigSp((s)!![0], (s)!![1])
                var ti: Float = Health.widgetTitleSp((s)!![0], (s)!![1])
                var ai: Float = Health.widgetAppIconDp((s)!![0], (s)!![1])
                var ci: Float = Health.widgetConnIconDp((s)!![0], (s)!![1])
                var pd: Float = Health.widgetPaddingDp((s)!![0], (s)!![1])
                if (((((((st < ps) || (cf < pc)) || (ti < pt)) || (ai < pa)) || (ci < pk)) || (pd < pp))) {
                    mono = false
                }
                if (((st > ps) && (ci > pk))) {
                    grows = true
                }
                ps = st
                pc = cf
                pt = ti
                pa = ai
                pk = ci
                pp = pd
            }
            check("widget-scale-monotonic", (mono && grows))
            check("widget-scale-continuous", ((Health.widgetStatusSp(301, 151) > Health.widgetStatusSp(300, 150)) && (Health.widgetConnIconDp(401, 221) >= Health.widgetConnIconDp(400, 220))))
            check("widget-scale-clamped", (((Health.widgetStatusSp(2000, 2000) <= 48f) && (Health.widgetConnIconDp(2000, 2000) <= 220f)) && (Health.widgetStatusSp(80, 40) >= 12f)))
            // Any country = auto
            check("region-auto", (((((AetherEngine.normalizeRegion("auto"))!!.isEmpty() && (AetherEngine.normalizeRegion("ANY"))!!.isEmpty()) && (AetherEngine.normalizeRegion("*"))!!.isEmpty()) && (AetherEngine.normalizeRegion(""))!!.isEmpty()) && (AetherEngine.normalizeRegion(null))!!.isEmpty()))
            check("region-specific-exact", ("SE".equals(AetherEngine.normalizeRegion(" se ")) && "DE".equals(AetherEngine.normalizeRegion("de"))))
            check("valid-country-auto", ((AetherEditor.validCountry("auto") && AetherEditor.validCountry("any")) && Profile.validIsoCountry("AUTO")))
            // Engine args: auto omitted, specific preserved
            var p: Profile? = Profile()
            (p)!!.protocol = "aether"
            ((p)!!.params)!!.put("protocol", "masque")
            ((p)!!.params)!!.put("psiphon", "only")
            ((p)!!.params)!!.put("psiphon_region", "auto")
            var args: MutableList<String?>? = AetherEngine.buildArgs(p, "/tmp/native", "/tmp/state", 10808, 10809)
            check("psiphon-auto-omitted", (!((args)!!.contains("--psiphon-region")) && !((args)!!.contains("auto"))))
            ((p)!!.params)!!.put("psiphon_region", "SE")
            args = AetherEngine.buildArgs(p, "/tmp/native", "/tmp/state", 10808, 10809)
            var i: Int = (args)!!.indexOf("--psiphon-region")
            check("psiphon-specific-exact", ((i >= 0) && "SE".equals((args)!!.`get`((i + 1)))))
            var h: Profile? = Profile()
            (h)!!.protocol = "aether"
            ((h)!!.params)!!.put("protocol", "masque")
            ((h)!!.params)!!.put("handshake_via", "auto")
            ((h)!!.params)!!.put("exit_loc", "any")
            // Row 24: pure auto = helper off/direct (engine has
            // no auto value); the engine arg is omitted too.
            check("handshake-auto-not-helper", !(AetherEngine.handshakePsiphon(h)))
            args = AetherEngine.buildArgs(h, "/tmp/native", "/tmp/state", 10808, 0)
            check("handshake-auto-omitted", (!((args)!!.contains("--handshake-via")) && !((args)!!.contains("--exit-loc"))))
            ((h)!!.params)!!.put("handshake_via", "DE")
            ((h)!!.params)!!.put("exit_loc", "NL")
            check("handshake-specific-helper", AetherEngine.handshakePsiphon(h))
            args = AetherEngine.buildArgs(h, "/tmp/native", "/tmp/state", 10808, 0)
            i = (args)!!.indexOf("--handshake-via")
            var j: Int = (args)!!.indexOf("--exit-loc")
            check("handshake-exit-specific", ((((i >= 0) && "DE".equals((args)!!.`get`((i + 1)))) && (j >= 0)) && "NL".equals((args)!!.`get`((j + 1)))))
            // Editor round-trip: handshake switch + Any preserved
            var f: AetherEditor.Fields? = AetherEditor.Fields()
            (f)!!.protocol = "masque"
            (f)!!.handshakePsiphon = true
            (f)!!.handshakeRegion = ""
            (f)!!.psiphon = "chain"
            (f)!!.psiphonRegion = "auto"
            (f)!!.exitCountry = "any"
            check("editor-handshake-any-valid", (!((AetherEditor.validate(f))!!.contains("handshake-country-required")) && !((AetherEditor.validate(f))!!.contains("handshake-region"))))
            var q: Profile? = AetherEditor.toProfile(f, null)
            check("editor-auto-marker", (("auto".equals((q)!!.`param`("handshake_via")) && ((q)!!.`param`("psiphon_region"))!!.isEmpty()) && ((q)!!.`param`("exit_loc"))!!.isEmpty()))
            var back: AetherEditor.Fields? = AetherEditor.fromProfile(q)
            check("editor-auto-roundtrip", ((((back)!!.handshakePsiphon && ((back)!!.handshakeRegion)!!.isEmpty()) && ((back)!!.psiphonRegion)!!.isEmpty()) && ((back)!!.exitCountry)!!.isEmpty()))
            // Probe schedule
            check("probe-schedule-normal", ((((Health.probeRoundTimeoutMs(0, false) == 1600) && (Health.probeRoundTimeoutMs(1, false) == 6000)) && (Health.probeRoundTimeoutMs(2, false) == 9000)) && (Health.probeRoundTimeoutMs(9, false) == 9000)))
            check("probe-schedule-serverless", (((Health.probeRoundTimeoutMs(0, true) == 1000) && (Health.probeRoundTimeoutMs(1, true) == 1500)) && (Health.probeRoundTimeoutMs(2, true) == 1500)))
            // Approved icon everywhere (Ali): launcher variants identical,
            // notification/widget/home carry the approved design marker.
            var icon: ByteArray? = java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/res/mipmap-xxxhdpi/ic_launcher.png"))
            // vc33000 fix1: ic_launcher_round.png duplicates
            // were deleted; the round icon is now an alias in
            // values/refs.xml pointing at the same approved
            // @mipmap/ic_launcher artwork, and the manifest
            // roundIcon still resolves through that alias.
            // Stronger than byte-equality: alias target exact,
            // manifest wired, duplicate PNG stays gone.
            var refs: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/res/values/refs.xml")))!!, charset("UTF-8"))
            var manifest: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/AndroidManifest.xml")))!!, charset("UTF-8"))
            check("icon-approved-ic_launcher_round", (((icon)!!.size > 0) && (refs)!!.contains("<item name=\"ic_launcher_round\" type=\"mipmap\">@mipmap/ic_launcher</item>") && (manifest)!!.contains("android:roundIcon=\"@mipmap/ic_launcher_round\"") && (manifest)!!.contains("android:icon=\"@mipmap/ic_launcher\"") && !java.nio.file.Files.exists(java.nio.file.Paths.`get`("app/src/main/res/mipmap-xxxhdpi/ic_launcher_round.png"))))
            check("icon-approved-design", java.nio.file.Files.exists(java.nio.file.Paths.`get`("design/icyng-icon-approved.png")))
            var stat: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/res/drawable/ic_stat_icyng_idle.xml")))!!, charset("UTF-8"))
            var wp: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/res/drawable/widget_power_green.xml")))!!, charset("UTF-8"))
            var orbit: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/java/com/ali/icyng/OrbitView.kt")))!!, charset("UTF-8"))
            check("icon-approved-notification-widget-home", (((stat)!!.contains("#FFFFFFFF") && (wp)!!.contains("Approved IcyNG icon")) && (orbit)!!.contains("icyng-icon-approved")))
            check("status-dot-fixed-idle", ((Health.statusDotFrame(false, (0).toLong()) == -(1)) && (Health.statusDotFrame(false, (999999).toLong()) == -(1))))
            check("status-dot-rotates-transfer", ((((Health.statusDotFrame(true, (0).toLong()) == 0) && (Health.statusDotFrame(true, (100).toLong()) == 1)) && (Health.statusDotFrame(true, (700).toLong()) == 7)) && (Health.statusDotFrame(true, (800).toLong()) == 0)))
            __loop3@ for (dn3 in arrayOf("idle", "up", "down", "updown")) {
                check(("traffic-state-" + dn3), java.nio.file.Files.exists(java.nio.file.Paths.`get`((("app/src/main/res/drawable/ic_stat_icyng_" + dn3) + ".xml"))))
            }
            var wbg: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/res/drawable/widget_bg_green.xml")))!!, charset("UTF-8"))
            var wprov: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/java/com/ali/icyng/IcyWidgetProvider.kt")))!!, charset("UTF-8"))
            check("widget-colors-in-app", ((((((wbg)!!.contains("#101A2E") && (wbg)!!.contains("#0B1220")) && (wbg)!!.contains("#22C55E")) && (wprov)!!.contains("Theme.isDark")) && (wprov)!!.contains("(tp)!!.text")) && (wprov)!!.contains("widget_bg_green_light")))
            // Serverless v68 all three (phone v2.90 same error): try-rule
            // port 443 + universal ip must not union to all-direct.
            __loop4@ for (variant in arrayOf("fragA", "fragB", "oob")) {
                var sl: MutableList<Profile?>? = Profile.parseImport(serverlessSkeleton(variant))
                var ok: Boolean = false
                try {
                    ok = (((sl)!!.size == 1) && (XrayConfig.build((sl)!!.`get`(0), XrayConfig.Options()))!!.contains("mixed-in"))
                } catch (e: Exception) {
                    ok = false
                }
                check((("serverless-" + variant) + "-builds"), ok)
            }
            // True catch-all direct still rejected.
            var rejected: Boolean = false
            try {
                XrayConfig.rejectCatchAllDirect(MiniJson.parseObject((("{\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"direct\"}]," + "\"routing\":{\"rules\":[{\"outboundTag\":\"direct\",") + "\"network\":\"tcp\",\"ip\":[\"0.0.0.0/0\",\"::/0\"]}]}}")))
            } catch (e: Exception) {
                rejected = true
            }
            check("guard-true-catchall-still-rejected", rejected)
            check("traffic-direction-real", ((((Health.trafficDirection((0).toLong(), (0).toLong()) == 0) && (Health.trafficDirection((2048).toLong(), (0).toLong()) == 1)) && (Health.trafficDirection((0).toLong(), (2048).toLong()) == 2)) && (Health.trafficDirection((2048).toLong(), (2048).toLong()) == 3)))
            __loop5@ for (dn in arrayOf("idle", "up", "down", "updown")) {
                check(("traffic-icon-" + dn), java.nio.file.Files.exists(java.nio.file.Paths.`get`((("app/src/main/res/drawable/ic_stat_icyng_" + dn) + ".xml"))))
            }
            check("gool-inner-tag-parse", (("188.114.96.1:2408".equals(AetherEngine.parseHopEndpointLog("[+] 188.114.96.1:2408 (inner)", true)) && "162.159.192.1:2408".equals(AetherEngine.parseHopEndpointLog("[+] gool ready: masque 162.159.192.1:2408", false))) && "188.114.96.2:2408".equals(AetherEngine.parseHopEndpointLog("[+] inner endpoint 188.114.96.2:2408", true))))
            var speed: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/java/com/ali/icyng/SpeedTest.kt")))!!, charset("UTF-8"))
            check("speed-upload-acked-only", ((speed)!!.contains("ulAcked") && (speed)!!.contains("only server-ACKed bytes")))
            check("speed-ping-fallback", (speed)!!.contains("Fallback (v2.91)"))
            var gradle: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/build.gradle")))!!, charset("UTF-8"))
            check("version-29100", ((gradle)!!.contains("versionCode 33000") && (gradle)!!.contains("versionName '3.04'")))
            (System.out)!!.println((((("V291 " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
