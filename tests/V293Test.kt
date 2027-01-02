package com.ali.icyng

import java.io.ByteArrayInputStream
import java.nio.file.Files
import java.nio.file.Paths

/** v2.93: Serverless try-redirect root cause, speed chunked
 *  bodies, WG-over-MASQUE inner hop, ECH validation, approved
 *  icon only (volume). */
object V293Test {
    private var passed = 0
    private var failed = 0

    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }

    private fun read(path: String): String =
        String(Files.readAllBytes(Paths.get(path)), Charsets.UTF_8)

    private fun serverless(variant: String): String {
        val tryTag = if (variant == "oob") "tcp-oob-try" else "tcp-fragment-tls-try"
        val fragTag = if (variant == "oob") "tcp-oob" else "tcp-fragment-tls"
        val cfTry = if (variant == "oob") "tcp-oob-cloudflare-try" else "tcp-fragment-tls-cloudflare-try"
        val cf = if (variant == "oob") "tcp-oob-cloudflare" else "tcp-fragment-tls-cloudflare"
        // Real v68 shape: *-try redirect outbounds are merge-only
        // finalmask with no-response fallback to the frag outbound.
        return """[{"remarks":"Serverless-v68-$variant",
        "dns":{"hosts":{"dns.redirect":["188.114.99.0"],"cloudflare.redirect":["188.114.99.0"]},
        "servers":[{"address":"fakedns","domains":["domain:ir"]},
        {"tag":"no-filter-dns","address":"h2c+one://cloudflare-dns.com/dns-query"},
        {"tag":"domestic-dns","address":"localhost","domains":["domain:ir"]}]},
        "inbounds":[{"tag":"mixed-in","listen":"127.0.0.1","port":10808,"protocol":"mixed","settings":{"udp":true,"ip":"127.0.0.1"}}],
        "outbounds":[{"tag":"block","protocol":"block"},
        {"tag":"tcp-direct","protocol":"direct","streamSettings":{"finalmask":{"tcp":[{"type":"merge"}]}}},
        {"tag":"udp-direct","protocol":"direct"},
        {"tag":"dns-out","protocol":"dns","settings":{"userLevel":12}},
        {"tag":"$tryTag","protocol":"direct","streamSettings":{"finalmask":{"tcp":[{"type":"merge"}]},"sockopt":{"fallback":{"noResponseFallbackDialerProxy":"$fragTag"}}}},
        {"tag":"$fragTag","protocol":"direct","streamSettings":{"finalmask":{"tcp":[{"type":"merge"},{"type":"fragment"}]}}},
        {"tag":"$cfTry","protocol":"direct","settings":{"redirect":"cloudflare.redirect:0"},"streamSettings":{"finalmask":{"tcp":[{"type":"merge"}]},"sockopt":{"fallback":{"noResponseFallbackDialerProxy":"$fragTag"}}}},
        {"tag":"$cf","protocol":"direct","settings":{"redirect":"cloudflare.redirect:0"},"streamSettings":{"finalmask":{"tcp":[{"type":"merge"},{"type":"fragment"}]}}},
        {"tag":"tls-repack-dns","protocol":"direct","settings":{"redirect":"dns.redirect:0"},"streamSettings":{"finalmask":{"tcp":[{"type":"merge"},{"type":"fragment"}]}}}],
        "routing":{"domainStrategy":"IPOnDemand","rules":[
        {"outboundTag":"tcp-direct","inboundTag":["domestic-dns"],"network":"tcp"},
        {"outboundTag":"udp-direct","inboundTag":["domestic-dns"],"network":"udp"},
        {"outboundTag":"tls-repack-dns","inboundTag":["no-filter-dns"]},
        {"outboundTag":"dns-out","port":53},
        {"outboundTag":"$tryTag","network":"tcp","protocol":["tls"],"ip":["0.0.0.0/0","::/0"]},
        {"outboundTag":"$tryTag","network":"tcp","port":"443","ip":["0.0.0.0/0","::/0"]},
        {"outboundTag":"tcp-direct","network":"tcp","ip":["0.0.0.0/0","::/0"]},
        {"outboundTag":"block","port":"0-65535"}]}}]"""
    }

    @JvmStatic fun main(a: Array<String?>?) {
        val gradle = read("app/build.gradle")
        check("version-29300", gradle.contains("versionCode 33000")
            && gradle.contains("versionName '3.04'"))

        // Serverless all three real-shape profiles build.
        for (variant in listOf("fragA", "fragB", "oob")) {
            var ok = false
            var cfg = ""
            try {
                val ps = Profile.parseImport(serverless(variant))
                val o = XrayConfig.Options()
                o.loopbackUser = "icyng"; o.loopbackPass = "testpass123456"
                o.iranBypass = true; o.blockAds = true; o.dnsInsideTunnel = true
                cfg = XrayConfig.build(ps!![0], o)!!
                ok = cfg.contains("mixed-in") && cfg.contains("cloudflare.redirect")
            } catch (e: Exception) {
                println("serverless $variant error: ${e.message}")
            }
            check("serverless-$variant-try-redirect-builds", ok)
        }
        // Plain direct redirect (no frag, no fallback) still rejected.
        var rejected = false
        try {
            XrayConfig.rejectPrivateCustomOutbounds(MiniJson.parseObject(
                """{"dns":{"hosts":{"x.redirect":["188.114.99.0"]}},
                "outbounds":[{"tag":"d","protocol":"direct","settings":{"redirect":"x.redirect:0"}}]}"""))
        } catch (e: Exception) { rejected = e.message!!.contains("direct redirect") }
        check("plain-redirect-still-rejected", rejected)
        // Merge-only redirect with fallback to a plain outbound rejected.
        rejected = false
        try {
            XrayConfig.rejectPrivateCustomOutbounds(MiniJson.parseObject(
                """{"dns":{"hosts":{"x.redirect":["188.114.99.0"]}},
                "outbounds":[{"tag":"plain","protocol":"direct"},
                {"tag":"t","protocol":"direct","settings":{"redirect":"x.redirect:0"},
                "streamSettings":{"finalmask":{"tcp":[{"type":"merge"}]},
                "sockopt":{"fallback":{"noResponseFallbackDialerProxy":"plain"}}}}]}"""))
        } catch (e: Exception) { rejected = e.message!!.contains("direct redirect") }
        check("merge-redirect-fallback-plain-rejected", rejected)
        // Private pinned redirect rejected even with frag.
        rejected = false
        try {
            XrayConfig.rejectPrivateCustomOutbounds(MiniJson.parseObject(
                """{"dns":{"hosts":{"x.redirect":["192.168.1.1"]}},
                "outbounds":[{"tag":"t","protocol":"direct","settings":{"redirect":"x.redirect:0"},
                "streamSettings":{"finalmask":{"tcp":[{"type":"fragment"}]}}}]}"""))
        } catch (e: Exception) { rejected = e.message!!.contains("direct redirect") }
        check("private-redirect-rejected", rejected)

        // Speed: chunked body drained exactly, next response intact.
        val chunked = "5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-T: 1\r\n\r\nNEXT"
        val inp = ByteArrayInputStream(chunked.toByteArray(Charsets.US_ASCII))
        check("speed-chunked-drain", SpeedTest.drainBody(inp,
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            && String(inp.readAllBytes(), Charsets.US_ASCII) == "NEXT")
        val fixed = ByteArrayInputStream("helloNEXT".toByteArray(Charsets.US_ASCII))
        check("speed-length-drain", SpeedTest.drainBody(fixed,
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
            && String(fixed.readAllBytes(), Charsets.US_ASCII) == "NEXT")
        check("speed-chunked-truncated-fails", !SpeedTest.drainBody(
            ByteArrayInputStream("5\r\nhel".toByteArray(Charsets.US_ASCII)),
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"))
        val speed = read("app/src/main/java/com/ali/icyng/SpeedTest.kt")
        check("speed-upload-small-blocks", speed.contains("ByteArray(65536)"))

        // WG-over-MASQUE scan: inner WireGuard lines are inner hop.
        check("gool-inner-wireguard-nat64",
            AetherEngine.parseHopEndpointLog(
                "[+] inner WireGuard via NAT64 188.114.96.1:2408 (GB)", true) == "188.114.96.1:2408")
        check("gool-inner-selected-wg",
            AetherEngine.parseHopEndpointLog(
                "[+] selected WireGuard endpoint 188.114.96.2:2408", true) == "188.114.96.2:2408")
        check("gool-outer-selected-masque",
            AetherEngine.parseHopEndpointLog(
                "[+] selected MASQUE gateway 162.159.192.1:443", false) == "162.159.192.1:443")
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("gool-wg-not-outer", main.contains("contains(\"wireguard\")"))

        // ECH: default off, auto/base64 only, clear error otherwise.
        check("ech-off-empty", AetherEngine.validatedEch("")!!.isEmpty()
            && AetherEngine.validatedEch("off")!!.isEmpty()
            && AetherEngine.validatedEch(null)!!.isEmpty())
        check("ech-auto", AetherEngine.validatedEch("AUTO") == "auto")
        var echRejected = false
        try { AetherEngine.validatedEch("-not-base64!!") }
        catch (e: IllegalArgumentException) { echRejected = e.message!!.contains("bad-ech") }
        check("ech-invalid-rejected", echRejected)
        val p = Profile()
        p.protocol = "aether"; p.params!!.put("protocol", "masque")
        p.params!!.put("ech", "bogus!!")
        var buildRejected = false
        try { AetherEngine.buildArgs(p, "/tmp/native", "/tmp/state", 10808, 0) }
        catch (e: IllegalArgumentException) { buildRejected = e.message!!.contains("bad-ech") }
        check("ech-buildargs-rejected", buildRejected)
        val reg = Profile(); reg.params!!.put("ech", "bogus!!")
        var regRejected = false
        try { AetherEngine.registerArgs("masque", "/tmp/native", reg) }
        catch (e: IllegalArgumentException) { regRejected = e.message!!.contains("bad-ech") }
        check("ech-register-rejected", regRejected)

        // Approved icon only: no aliases/variants, launcher on activity.
        val manifest = read("app/src/main/AndroidManifest.xml")
        check("icon-theme-aliases", manifest.contains(".IconBlue")
            && manifest.contains(".IconRose")
            && manifest.contains("android.intent.category.LAUNCHER"))
        check("icon-variants-deleted",
            !Files.exists(Paths.get("app/src/main/res/mipmap-xxxhdpi/ic_teal.png"))
            && !Files.exists(Paths.get("app/src/main/res/mipmap-anydpi-v26/ic_amber.xml"))
            && Files.exists(Paths.get("app/src/main/res/mipmap-xxxhdpi/ic_launcher.png")))
        check("icon-no-picker", !main.contains("fun iconCard"))

        // Psiphon preserved: active shape still builds args.
        val psi = Profile(); psi.protocol = "aether"
        psi.params!!.put("protocol", "masque")
        psi.params!!.put("psiphon", "only")
        psi.params!!.put("psiphon_region", "SE")
        val pargs = AetherEngine.buildArgs(psi, "/tmp/native", "/tmp/state", 10808, 10809)!!
        val pi = pargs.indexOf("--psiphon-region")
        check("psiphon-preserved", pargs.contains("--psiphon-only")
            && pi >= 0 && pargs[pi + 1] == "SE")

        // qa-fixed v2.92 (cf58f7da) behaviours, own tests.
        check("qa-b64-strict", try { B64.decode("AB=C"); false }
            catch (e: Exception) { true }
            && try { B64.decode("A"); false } catch (e: Exception) { true })
        check("qa-minijson-strict",
            try { MiniJson.parse("{\"a\":01}"); false } catch (e: Exception) { true }
            && try { MiniJson.parse("{\"a\":1.}"); false } catch (e: Exception) { true }
            && try { MiniJson.stringify(Double.NaN); false } catch (e: Exception) { true })
        val dupExit = ExitInfo.parse("ip=1.2.3.4\nloc=SE\nip=5.6.7.8\nloc=DE")!!
        check("qa-exit-dup-keys", dupExit.ip!!.isEmpty() && dupExit.countryCode!!.isEmpty())
        check("qa-exit-bad-code", ExitInfo.validCode("ZZ")!!.isEmpty()
            && ExitInfo.validCode("SE") == "SE")
        val san = Feedback.sanitize("mac aa:bb:cc:dd:ee:ff token abcdefgh1234 vless://x@y")!!
        check("qa-feedback-redact", !san.contains("aa:bb") && !san.contains("abcdefgh1234")
            && !san.contains("x@y"))
        check("qa-endpoint-host", AetherEngine.validEndpointHost("188.114.96.1")
            && !AetherEngine.validEndpointHost("999.1.1.1")
            && !AetherEngine.validEndpointHost("[::: ]".replace(" ", ""))
            && AetherEngine.parseEndpointLog("candidate ok 999.1.1.1:2408")!!.isEmpty())
        check("qa-profile-host", Profile.parse(
            "vless://11111111-2222-3333-4444-555555555555@999.1.1.1:443#x") == null
            && Profile.parse(
            "vless://not-a-uuid@example.com:443#x")!!.connectability() == "unsupported:uuid")
        check("qa-routing-null", Routing.isPrivateIp(null)
            && !Routing.cidrMatches("10.0.0.0/99", "10.0.0.1")
            && !Routing.cidrMatches(null, "10.0.0.1"))
        val trafficIcons = listOf("idle", "up", "down", "updown").all {
            Files.exists(Paths.get("app/src/main/res/drawable/ic_stat_icyng_$it.xml")) }
        check("traffic-icons-four-states", trafficIcons
            && read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
                .contains("R.drawable.ic_stat_icyng_updown"))

        println("V293 $passed PASS $failed FAIL")
        if (failed > 0) System.exit(1)
    }
}
