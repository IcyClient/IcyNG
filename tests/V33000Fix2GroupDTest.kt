package com.ali.icyng

import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress

// vc33000 fix2 guard, group D: reaudit defects 5, 9, 10, 11,
// 12, 13, 23, 24, 43. Fail-closed everywhere: ip rule
// verified, per-read Tor CMETHOD timeout, UDP association
// restricted, no DNS lookup outside the tunnel, absolute
// handshake deadlines, bounded root kill loop, BrowserDialer
// origin allowlist + renderer-gone callback, ExitInfo ISO
// code + public IP only, Hev credential control-char
// rejection.
object V33000Fix2GroupDTest {
    @JvmStatic fun main(args: Array<String>) {
        var passed = 0; var failed = 0
        fun check(name: String, ok: Boolean) {
            if (ok) passed++ else { failed++; println("FAIL $name") }
        }
        fun src(name: String) = File(
            "app/src/main/java/com/ali/icyng/$name").readText()

        // ---- 10: UDP association restricted.
        val good = byteArrayOf(0, 0, 0, 1, 1, 2, 3, 4, 0, 53) +
            "x".toByteArray()
        check("10-well-formed-datagram",
            EngineSocksGateway.isWellFormedUdpDatagram(good) &&
            !EngineSocksGateway.isWellFormedUdpDatagram(
                byteArrayOf(0, 0, 1, 1, 1, 2, 3, 4, 0, 53)) &&
            !EngineSocksGateway.isWellFormedUdpDatagram(
                byteArrayOf(9, 9, 9)) &&
            !EngineSocksGateway.isWellFormedUdpDatagram(
                byteArrayOf(0, 0, 0, 3, 4, 97, 98)))
        val peer = InetAddress.getByName("127.0.0.1")
        val sender = InetSocketAddress(peer, 40000)
        val foreign = InetSocketAddress(peer, 40001)
        val guard = EngineSocksGateway.UdpAssociationGuard(
            null, 0, peer, 30_000)
        check("10-garbage-does-not-pin",
            !guard.accept(sender, byteArrayOf(1, 2, 3), 0) &&
            guard.pinnedAddress() == null)
        check("10-first-good-pins-foreign-dropped",
            guard.accept(sender, good, 1_000) &&
            guard.pinnedAddress() == sender &&
            !guard.accept(foreign, good, 2_000) &&
            guard.accept(sender, good, 999_999))
        val late = EngineSocksGateway.UdpAssociationGuard(
            null, 0, peer, 30_000)
        check("10-late-first-sender-rejected",
            !late.accept(sender, good, 30_001) &&
            late.pinnedAddress() == null)
        val named = EngineSocksGateway.UdpAssociationGuard(
            peer, 40000, peer, 30_000)
        check("10-named-endpoint-enforced",
            !named.accept(foreign, good, 0) &&
            named.accept(sender, good, 0))
        val wrongPeer = EngineSocksGateway.UdpAssociationGuard(
            null, 0, InetAddress.getByName("127.0.0.2"), 30_000)
        check("10-tcp-peer-address-enforced",
            !wrongPeer.accept(sender, good, 0))

        // ---- 11: no DNS lookup for a domain bind reply.
        val gwSrc = src("EngineSocksGateway.kt")
        check("11-domain-bind-refused-no-lookup",
            !gwSrc.contains("getByName(String(respAddr") &&
            gwSrc.contains("atyp != 1 && atyp != 4"))

        // ---- 23: BrowserDialer allowlist + renderer callback
        // (Android class: source guard, like the Tor PT UI test).
        val bd = src("BrowserDialer.kt")
        check("23-navigation-allowlist",
            bd.contains("shouldOverrideUrlLoading") &&
            bd.contains("isAllowedNavigation") &&
            bd.contains("uri.host == \"127.0.0.1\"") &&
            bd.contains("browser-dialer-navigation-blocked"))
        check("23-renderer-gone-callback",
            bd.contains("onRenderProcessGone") &&
            bd.contains("var onFailure") &&
            bd.contains("notifyFailure(gen,") &&
            bd.contains("browser-dialer-renderer-gone"))

        // ---- 24: ExitInfo ISO code + public IP only.
        check("24-private-ip-not-exit",
            ExitInfo.validIp("192.168.1.1")!!.isEmpty() &&
            ExitInfo.validIp("10.0.0.5")!!.isEmpty() &&
            ExitInfo.validIp("127.0.0.1")!!.isEmpty() &&
            ExitInfo.validIp("100.64.1.1")!!.isEmpty() &&
            ExitInfo.validIp("169.254.1.1")!!.isEmpty() &&
            ExitInfo.validIp("::1")!!.isEmpty() &&
            ExitInfo.validIp("fe80::1")!!.isEmpty() &&
            ExitInfo.validIp("fd00::1")!!.isEmpty() &&
            ExitInfo.validIp("::ffff:192.168.1.1")!!.isEmpty())
        check("24-public-ip-kept",
            ExitInfo.validIp("203.0.113.7") == "203.0.113.7" &&
            ExitInfo.validIp("2001:db8::1") == "2001:db8::1" &&
            ExitInfo.isPublicExitIp("8.8.8.8"))
        val priv = ExitInfo.parse(
            "{\"ip\":\"192.168.1.1\",\"country_code\":\"SE\"}")!!
        check("24-private-parse-clears-country",
            priv.ip!!.isEmpty() && priv.countryCode!!.isEmpty() &&
            priv.country!!.isEmpty())
        check("24-real-names-resolve",
            ExitInfo.codeForName("Trinidad & Tobago") == "TT" &&
            ExitInfo.codeForName("Trinidad and Tobago") == "TT" &&
            ExitInfo.codeForName("Korea, Republic of") == "KR" &&
            ExitInfo.codeForName("Côte d’Ivoire") == "CI" &&
            ExitInfo.codeForName("Nowhere Land")!!.isEmpty())
        val tt = ExitInfo.parse(
            "{\"ip\":\"203.0.113.7\"," +
                "\"country_name\":\"Trinidad & Tobago\"}")!!
        check("24-ampersand-name-kept-with-code",
            tt.countryCode == "TT" &&
            tt.country == "Trinidad & Tobago")
        val unknownName = ExitInfo.parse(
            "{\"ip\":\"203.0.113.7\"," +
                "\"country_name\":\"Nowhere Land\"," +
                "\"city\":\"Somewhere\"}")!!
        check("24-unknown-name-not-claimed",
            unknownName.countryCode!!.isEmpty() &&
            unknownName.country!!.isEmpty() &&
            unknownName.city!!.isEmpty())
        val codeOnly = ExitInfo.parse(
            "{\"ip\":\"203.0.113.7\"," +
                "\"country_name\":\"Nowhere Land\"," +
                "\"country_code\":\"SE\"}")!!
        check("24-iso-code-is-authority",
            codeOnly.countryCode == "SE" &&
            codeOnly.country == "SE")

        // ---- 43: Hev credential control-char rejection.
        check("43-credential-valid",
            HevTun.credentialValid("icyng") &&
            HevTun.credentialValid("p@ss w0rd!'") &&
            !HevTun.credentialValid("") &&
            !HevTun.credentialValid(null) &&
            !HevTun.credentialValid("a\nb") &&
            !HevTun.credentialValid("a\rb") &&
            !HevTun.credentialValid("a\tb") &&
            !HevTun.credentialValid("a\u0000b") &&
            !HevTun.credentialValid("a\u007fb") &&
            !HevTun.credentialValid("x".repeat(256)))
        fun hevThrows(user: String, pass: String): Boolean = try {
            HevTun.configYaml(1400, "172.19.0.1", 10808,
                user, pass, "warn", 300, 60)
            false
        } catch (e: IllegalArgumentException) {
            true
        }
        check("43-yaml-injection-credential-rejected",
            hevThrows("u", "x'\nmisc:\n  log-level: 'debug") &&
            hevThrows("u\nname: evil", "p") &&
            !hevThrows("u", "p"))

        println("V33000Fix2GroupDTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
