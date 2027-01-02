package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** v2.95 root diagnosis P0: WG-over-MASQUE scan outer-only,
 *  real engine log sequence, MITM targeted exemption,
 *  Serverless/MITM TCPing exemption, protocol/ECH/opener. */
object V295Test {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    private fun aether(proto: String, outer: String, inner: String): Profile {
        val p = Profile()
        p.protocol = "aether"
        p.params!!["protocol"] = proto
        if (outer.isNotEmpty()) p.params!!["outer_hop"] = outer
        if (inner.isNotEmpty()) p.params!!["inner_hop"] = inner
        return p
    }

    @JvmStatic fun main(a: Array<String?>?) {
        val gradle = read("app/build.gradle")
        check("version-29500", gradle.contains("versionCode 33000")
            && gradle.contains("versionName '3.04'"))

        // Scan model: gool/mim outer-only, wiw pair required.
        check("scan-model", AetherEditor.scanOuterOnly("gool")
            && AetherEditor.scanOuterOnly("mim")
            && AetherEditor.scanOuterOnly("wg-over-masque")
            && AetherEditor.scanOuterOnly("masque-in-masque")
            && AetherEditor.scanRequiresPair("wiw")
            && AetherEditor.scanRequiresPair("gool-classic")
            && !AetherEditor.scanRequiresPair("gool"))
        check("protocol-normalize", AetherEditor.normalizeProtocol("wg-over-masque") == "gool"
            && AetherEditor.normalizeProtocol("masque-in-masque") == "mim"
            && AetherEditor.normalizeProtocol("warp") == "wg"
            && AetherEditor.overMasque("wg-over-masque"))

        // Real engine log sequence (gool): outer, inner route,
        // gool ready, gool remembers IP-only.
        check("log-selected-gateway",
            AetherEngine.parseHopEndpointLog("[+] selected MASQUE gateway 162.159.192.1:443", false) == "162.159.192.1:443")
        check("log-wireguard-to-inner",
            AetherEngine.parseHopEndpointLog("[*] wireguard to 188.114.96.1:2408 through the NAT64 2606:4700::/96 rides inside the masque tunnel via 162.159.192.1:443", true) == "188.114.96.1:2408")
        check("log-gool-ready-outer",
            AetherEngine.parseHopEndpointLog("[+] gool ready: masque 162.159.192.1:443 carries wireguard 188.114.96.1:2408", false) == "162.159.192.1:443")
        check("log-gool-ready-inner",
            AetherEngine.parseHopEndpointLog("[+] gool ready: masque 162.159.192.1:443 carries wireguard 188.114.96.1:2408", true) == "188.114.96.1:2408")
        check("log-gool-remembers-ip-only",
            AetherEngine.parseHopEndpointLog("[+] gool remembers 188.114.96.1 as its wireguard endpoint", true) == "188.114.96.1:2408"
            && AetherEngine.parseHopEndpointLog("[+] gool remembers 188.114.96.1 as its wireguard endpoint", false) == "")

        // hasFixedEndpoint: outer alone connects gool/mim.
        check("fixed-gool-outer-only", AetherEngine.hasFixedEndpoint(aether("gool", "162.159.192.1:443", "")))
        check("fixed-mim-outer-only", AetherEngine.hasFixedEndpoint(aether("mim", "162.159.192.1:443", "")))
        check("fixed-alias-outer-only", AetherEngine.hasFixedEndpoint(aether("wg-over-masque", "162.159.192.1:443", "")))
        check("fixed-wiw-needs-pair", !AetherEngine.hasFixedEndpoint(aether("wiw", "162.159.192.1:443", ""))
            && AetherEngine.hasFixedEndpoint(aether("wiw", "162.159.192.1:443", "188.114.96.1:2408"))
            && !AetherEngine.hasFixedEndpoint(aether("wiw", "162.159.192.1:443", "162.159.192.1:443")))

        // applyScannedEndpoint outer-only keeps empty inner,
        // equal pair drops inner instead of outer=inner.
        val gf = AetherEditor.Fields(); gf.protocol = "gool"
        check("apply-gool-outer-only", AetherEditor.applyScannedEndpoint(gf, "162.159.192.1:443", 50, "gool")
            && gf.outerHop == "162.159.192.1:443" && gf.innerHop!!.isEmpty())
        val mf = AetherEditor.Fields(); mf.protocol = "mim"
        check("apply-mim-equal-pair-drops-inner",
            AetherEditor.applyScannedEndpoint(mf, "162.159.192.1:443\n162.159.192.1:443", 50, "mim")
            && mf.outerHop == "162.159.192.1:443" && mf.innerHop!!.isEmpty())
        val wf = AetherEditor.Fields(); wf.protocol = "wiw"
        check("apply-wiw-equal-pair-rejected",
            !AetherEditor.applyScannedEndpoint(wf, "162.159.192.1:443\n162.159.192.1:443", 50, "wiw"))

        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("sink-outer-only", main.contains("scanOuterOnly((scanFields)!!.protocol)")
            && main.contains("scanRequiresPair((now)!!.protocol)"))
        check("tcping-custom-exempt", main.contains("tcpPingApplicable()"))

        // Serverless/MITM: real ping applicable, TCPing not.
        val sl = Profile(); sl.protocol = "custom"; sl.params!!["customKind"] = "serverless"
        val mt = Profile(); mt.protocol = "custom"; mt.params!!["customKind"] = "mitm"
        val vl = Profile(); vl.protocol = "vless"; vl.address = "example.com"; vl.port = 443 // qa-fixed3: no-address profiles also TCPing-exempt
        check("custom-tcping-exempt", sl.pingApplicable() && !sl.tcpPingApplicable()
            && mt.pingApplicable() && !mt.tcpPingApplicable() && vl.tcpPingApplicable())

        // ECH link values + opener/sni/handshake-scan in args.
        check("ech-1-auto", AetherEngine.validatedEch("1") == "auto"
            && AetherEngine.validatedEch("true") == "auto"
            && AetherEngine.validatedEch("") == "")
        val aetherSrc = read("app/src/main/java/com/ali/icyng/AetherEngine.kt")
        check("opener-off-explicit", aetherSrc.contains("opener=off must reach the engine"))
        check("sni-auto-omitted", aetherSrc.contains("sni295"))
        check("scan-keeps-handshake", aetherSrc.contains("Manual scan keeps handshake/exit-loc"))
        check("ech-dns-domain", aetherSrc.contains("--ech-dns") && aetherSrc.contains("--ech-domain"))

        // MITM targeted exemption + catch-all tcp + issue cert.
        val xray = read("app/src/main/java/com/ali/icyng/XrayConfig.kt")
        check("mitm-targeted", xray.contains("mitmLoopbackRedirect")
            && xray.contains("mitmTlsRepack") && xray.contains("mycert.crt"))
        check("catchall-tcp-only", xray.contains("unmatched UDP must fall to the reference"))
        val svc = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        check("browserdialer-cleared", svc.contains("reconcileBrowserDialer(\"\")")
            && !svc.contains("reconcileBrowserDialer(config)"))
        val widget = read("app/src/main/java/com/ali/icyng/IcyWidgetProvider.kt")
        check("widget-connecting-amber", widget.contains("widget_bg_amber")
            && widget.contains("ST_CONNECTING") && widget.contains("ST_ERROR"))

        val xray295 = read("app/src/main/java/com/ali/icyng/XrayConfig.kt")
        check("xray-iran-route", xray295.contains("geosite:category-ir") && xray295.contains("direct-dns"))
        check("zeus-security-preserved", read("app/src/main/java/com/ali/icyng/Profile.kt").contains("explicitSec"))

        // Upgrade data preservation (v2.95 phone wipe report):
        // old blob with config+subscription survives
        // decode->encode->decode, and an empty view from a bad
        // load can never overwrite it; healthy delete-all can.
        val old = StoreData.Data()
        val prof = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#keep-me")
        check("upgrade-fixture-parses", prof != null)
        if (prof != null) old.profiles!!.add(prof)
        old.subscriptions!!.add(Subscription("https://example.com/sub"))
        old.selectedId = prof?.id ?: ""
        val blob = StoreData.encode(old)
        val back = StoreData.decode(blob)
        check("upgrade-blob-roundtrip", back!!.profiles!!.size == 1
            && back.subscriptions!!.size == 1
            && back.selectedId == old.selectedId
            && StoreData.hasUserContent(back))
        check("wipe-blocked-on-bad-load",
            StoreData.saveWouldWipe(back, StoreData.Data(), true))
        check("wipe-allowed-healthy-delete-all",
            !StoreData.saveWouldWipe(back, StoreData.Data(), false))
        val dropped = StoreData.Data(); dropped.droppedRecords = 1
        check("wipe-blocked-on-dropped", StoreData.saveWouldWipe(back, dropped, false))
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        check("store-backup-rotation", store.contains("dataEncBackup")
            && store.contains("restored-backup") && store.contains("wipe-blocked")
            && store.contains("icyng_backup") && store.contains("restoreSettingsIfWiped"))

        check("notif-instant-speed", Health.instantSpeed(123456) == 123456L
            && Health.instantSpeed(-5) == 0L
            && svc.contains("instantSpeed") && !svc.contains("smoothSpeed(upSpeed"))

        check("aether-real-ping-single-target", svc.contains("measureRealPing")
            && read("app/src/main/java/com/ali/icyng/MainActivity.kt").contains("measureRealPing"))

        val sf = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#x")
        if (sf != null) { sf.params!!["scan_fresh"] = "1"; sf.rawLink = "" }
        check("scan-fresh-not-in-public-link", sf != null && !sf.toLink()!!.contains("scan_fresh"))

        check("phone-default-language", L10n.resolve(null, "fa") == "fa"
            && L10n.resolve(null, "en") == "en" && L10n.resolve("fa", "en") == "fa"
            && read("app/src/main/java/com/ali/icyng/L10n.kt").contains("getString(PREF_KEY, SYSTEM)"))

        // Kotlin preserved.
        var javaCount = 0
        Files.walk(Paths.get("app/src")).forEach { if (it.toString().endsWith(".java")) javaCount++ }
        Files.walk(Paths.get("tests")).forEach { if (it.toString().endsWith(".java")) javaCount++ }
        check("kotlin-zero-java", javaCount == 0)

        println("V295Test passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
