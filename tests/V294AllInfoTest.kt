package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** All-info troubleshooting 2026-12-30: WG outer-only, MITM,
 *  auto-delete exemption, notification cadence, pending expiry,
 *  speed callback gate, data-preservation slot. */
object V294AllInfoTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") } else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)
    private fun throwsBuild(json: String): Boolean {
        try {
            val p = Profile(); p.protocol = "custom"
            p.params!!.put("rawConfig", json)
            XrayConfig.build(p, XrayConfig.Options()); return false
        } catch (e: Exception) { return true }
    }
    private fun build(json: String): String {
        val p = Profile(); p.protocol = "custom"
        p.params!!.put("rawConfig", json)
        return XrayConfig.build(p, XrayConfig.Options())!!
    }
    private fun aeProfile(proto: String, outer: String, inner: String): Profile {
        val p = Profile(); p.protocol = "aether"
        p.params!!.put("protocol", proto)
        if (outer.isNotEmpty()) p.params!!.put("outer_hop", outer)
        if (inner.isNotEmpty()) p.params!!.put("inner_hop", inner)
        return p
    }

    @JvmStatic fun main(a: Array<String?>?) {
        // WG-MASQUE outer-only (root diagnosis A1)
        check("gool-outer-only-fixed",
            AetherEngine.hasFixedEndpoint(aeProfile("gool", "162.159.198.2:443", "")))
        check("mim-outer-only-fixed",
            AetherEngine.hasFixedEndpoint(aeProfile("mim", "162.159.198.2:443", "")))
        check("gool-classic-pair-required",
            !AetherEngine.hasFixedEndpoint(aeProfile("gool-classic", "162.159.198.2:443", ""))
                && AetherEngine.hasFixedEndpoint(aeProfile("gool-classic", "162.159.198.2:443", "188.114.97.5:2408"))
                && !AetherEngine.hasFixedEndpoint(aeProfile("gool-classic", "162.159.198.2:443", "162.159.198.2:443")))
        check("pair-required-only-classic",
            AetherEditor.pairRequired("gool-classic") && AetherEditor.pairRequired("wiw")
                && !AetherEditor.pairRequired("gool") && !AetherEditor.pairRequired("mim"))
        // Real engine log lines
        check("log-gool-ready-outer",
            AetherEngine.parseEndpointLog("[+] gool ready: masque 162.159.198.2:443 carries wireguard 188.114.97.5:2408") == "162.159.198.2:443")
        check("log-gool-inner-carries",
            AetherEngine.parseHopEndpointLog("[+] gool ready: masque 162.159.198.2:443 carries wireguard 188.114.97.5:2408", true) == "188.114.97.5:2408")
        check("log-gool-wireguard-to-inner",
            AetherEngine.parseHopEndpointLog("[*] wireguard to 188.114.97.5:2408 rides inside the masque tunnel via 162.159.198.2:443", true) == "188.114.97.5:2408")
        // Owner v3.02/v3.03: inner hop must be displayed;
        // IP-only remembers line = inner WG default :2408,
        // never an outer endpoint.
        check("log-gool-remembers-no-fabricated-inner",
            AetherEngine.parseHopEndpointLog("[+] gool remembers 188.114.97.5 as its wireguard endpoint", true) == "188.114.97.5:2408"
                && AetherEngine.parseHopEndpointLog("[+] gool remembers 188.114.97.5 as its wireguard endpoint", false)!!.isEmpty())
        check("log-mim-ready-outer",
            AetherEngine.parseEndpointLog("[+] masque-in-masque ready: 162.159.198.2:443 (outer) and 188.114.97.5:443 (inner)") == "162.159.198.2:443")
        // Protocol name normalization (PattNG links)
        check("proto-normalize",
            AetherEngine.normalizeProtocol("wg-over-masque") == "gool"
                && AetherEngine.normalizeProtocol("masque-in-masque") == "mim"
                && AetherEngine.normalizeProtocol("warp") == "wg"
                && AetherEditor.twoHops("wg-over-masque")
                && !AetherEditor.pairRequired("wg-over-masque"))
        val goolLink = aeProfile("wg-over-masque", "162.159.198.2:443", "")
        check("proto-normalize-fixed-endpoint", AetherEngine.hasFixedEndpoint(goolLink))
        val args = AetherEngine.buildArgs(goolLink, "/tmp/lib", "/tmp/state")!!
        check("proto-normalize-buildargs", args.contains("gool") && !args.contains("wg-over-masque"))

        // Auto-delete / TCPing exemption for Serverless+MITM (B1-1)
        val sl = Profile(); sl.protocol = "custom"; sl.params!!.put("customKind", "serverless")
        val mt = Profile(); mt.protocol = "custom"; mt.params!!.put("customKind", "mitm")
        val vl = Profile(); vl.protocol = "vless"; vl.address = "example.com"; vl.port = 443
        check("custom-tcping-exempt", !sl.tcpPingApplicable() && !mt.tcpPingApplicable() && vl.tcpPingApplicable())
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("autodelete-uses-tcping-applicable", main.contains("(pr)!!.pingApplicable() &&") && main.contains("(pr)!!.tcpPingApplicable() &&") && main.contains("!XrayConfig.needsEngine(pr) &&"))

        // MITM targeted exemptions (A7)
        val proxy = "{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":443,\"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]}}"
        val mitm = "{\"inbounds\":[{\"tag\":\"tls-decrypt\",\"protocol\":\"tunnel\",\"listen\":\"127.0.0.1\",\"port\":18080,\"settings\":{\"rewritePort\":443,\"followRedirect\":true},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"certificates\":[{\"usage\":\"issue\",\"certificateFile\":\"mycert.crt\",\"keyFile\":\"mycert.key\"}]}}}],\"outbounds\":[{\"tag\":\"redirect-out\",\"protocol\":\"freedom\",\"settings\":{\"redirect\":\"127.0.0.1:18080\"}},$proxy],\"routing\":{\"rules\":[{\"type\":\"field\",\"inboundTag\":[\"tls-decrypt\"],\"outboundTag\":\"redirect-out\"}]}}"
        val mitmBuilt = build(mitm)
        check("mitm-loopback-tunnel-allowed", mitmBuilt.contains("127.0.0.1:18080"))
        check("mitm-issue-cert-kept", mitmBuilt.contains("mycert.crt") && mitmBuilt.contains("mycert.key"))
        check("mitm-loopback-other-port-rejected", throwsBuild(mitm.replace("127.0.0.1:18080\"}},", "127.0.0.1:9999\"}},")))
        check("mitm-other-cert-stripped",
            !build(mitm.replace("mycert.crt", "evil.crt")).contains("evil.crt"))
        val repack = "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\",\"settings\":{\"redirect\":\"93.184.216.34:0\"},\"streamSettings\":{\"security\":\"tls\",\"finalmask\":{\"tcp\":[{\"type\":\"merge\"}]}}}]}"
        check("mitm-repack-tls-pinned-allowed", build(repack).contains("93.184.216.34"))
        check("mitm-repack-no-tls-rejected", throwsBuild(repack.replace("\"security\":\"tls\",", "")))

        // Notification cadence: previous normal ~1s, not 0.1s
        check("notification-due-1s", Health.notificationDue(0) && Health.notificationDue(10)
            && !Health.notificationDue(1) && !Health.notificationDue(9))
        val svc = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        // v2.95: tick itself is 1s, so notification each tick is the
        // normal 1s cadence (0.1s cancelled); tick%10 gate would make 10s.
        check("notification-gated", svc.contains("nextTickAtMs += 1000L")
            && !svc.contains("every 0.1s while"))

        // Notify-only: dead pending-install helper is gone.
        val now = 1_800_000_000_000L
        check("pending-expiry-helper-removed", Updater::class.java.methods.none { it.name == "pendingExpiry" })
        check("pending-launched-negative", !main.contains("markPendingLaunched")) // notify-only

        // Speed callback generation gate + stale ping
        check("speed-callback-gate",
            Health.speedCallbackAccept(2, 2, 5, 5, true)
                && !Health.speedCallbackAccept(1, 2, 5, 5, true)
                && !Health.speedCallbackAccept(2, 2, 4, 5, true)
                && !Health.speedCallbackAccept(2, 2, 5, 5, false))
        check("speed-progress-gated", main.contains("Health.speedCallbackAccept(myGen")
            && main.contains("SpeedTest.sampleUsable(bytes, elapsed)"))
        check("ping-stale", Health.pingStale(0, now) && Health.pingStale(now - 91_000, now)
            && !Health.pingStale(now - 10_000, now))

        // Widget help text + boot repaint
        val en = read("app/src/main/res/values/strings.xml")
        val fa = read("app/src/main/res/values-fa/strings.xml")
        check("widget-help-no-config-name",
            !en.contains("widget shows only the selected config name")
                && !fa.contains("ویجت فقط نام کانفیگ"))
        val boot = read("app/src/main/java/com/ali/icyng/BootReceiver.kt")
        check("boot-widget-refresh", boot.contains("IcyWidgetProvider.refreshAll(ctx)"))

        // P0 data preservation: previous-healthy slot
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        check("store-prev-slot", store.contains("dataEncPrev")
            && store.contains("recovered-prev"))


        // Auto-delete: every custom + undialable exempt
        val cust = Profile(); cust.protocol = "custom"
        val noAddr = Profile(); noAddr.protocol = "vless"; noAddr.address = ""; noAddr.port = 443
        val okP = Profile(); okP.protocol = "vless"; okP.address = "example.com"; okP.port = 443
        check("tcping-custom-exempt", !cust.tcpPingApplicable()
            && !noAddr.tcpPingApplicable() && okP.tcpPingApplicable())

        // Iran-direct custom: not tun-only, domain->IR IP resolves
        val irCfg = build("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}}],\"routing\":{\"rules\":[]}}")
        check("iran-custom-ipifnonmatch", irCfg.contains("geoip:ir")
            && irCfg.contains("IPIfNonMatch"))

        // SSRF private block resolves domain form
        check("private-block-ipifnonmatch", irCfg.contains("geoip:private")
            && irCfg.contains("domainStrategy"))

        // Finite Connecting budgets + Psiphon drift recheck
        val svc2 = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        check("finite-connect-budgets", svc2.contains("waitSocks(enginePort, -1L")
            && svc2.contains("probeDeadlineMs")
            && !svc2.contains("waitSocks(enginePort, (0).toLong())"))
        // Reaudit 17: the periodic selected-country recheck
        // now covers Tor exits too, not only Psiphon: the
        // expected region comes from
        // expectedExitRegion), two confirmed mismatches
        // restart, and stale Psiphon state is cleared only
        check("psiphon-region-recheck", svc2.contains("regionMismatchTicks")
            && svc2.contains("exit region drift")
            && svc2.contains("Health.expectedRegionForCheck(")
            && svc2.contains("(++regionMismatchTicks) >= 2"))
        // v3.01 removed the title view entirely (stronger than
        // visibility=gone); either form passes, title text never.
        check("widget-title-gone",
            read("app/src/main/res/layout/widget_icyng.xml").let { (!it.contains("widget_title") || it.contains("android:visibility=\"gone\"")) && !it.contains("android:text=\"IcyNG\"") })

        println("V294AllInfoTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
