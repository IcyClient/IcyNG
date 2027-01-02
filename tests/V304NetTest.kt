package com.ali.icyng

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.Paths

/** v3.04 network/security chunk: reserved-port copy, unknown
 *  security, half credentials, removed-protocol/DNS validation, non-global IPv6 rebinding, canonical embedded IPv4,
 *  GitHub redirect/atom/sums hardening, strict transfer-encoding.
 *  Synthetic fixtures only; no phone claim. */
object V304NetTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun throws(f: () -> Unit): Boolean =
        try { f(); false } catch (e: Exception) { true }
    private fun prof(proto: String, vararg kv: String): Profile {
        val p = Profile()
        p.protocol = proto
        p.address = "example.com"
        p.port = 443
        p.credential = "synthetic-cred"
        var i = 0
        while (i + 1 < kv.size) { p.params!![kv[i]] = kv[i + 1]; i += 2 }
        return p
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        // --- XrayConfig: reserved ports survive shallowCopy.
        val o = XrayConfig.Options()
        o.reservedPorts = intArrayOf(45678)
        val copy = XrayConfig.shallowCopy(o)!!
        check("reserved-copy", copy.reservedPorts.contentEquals(intArrayOf(45678)))
        copy.reservedPorts[0] = 1
        check("reserved-copy-cloned", o.reservedPorts[0] == 45678)
        val o2 = XrayConfig.Options()
        o2.reservedPorts = intArrayOf(45678); o2.socksPort = 45678
        check("reserved-still-rejected", throws { XrayConfig.validatePorts(o2) })

        // --- Unknown / padded security.
        check("security-unknown-rejected", throws {
            XrayConfig.build(prof("vless", "security", "foo"), XrayConfig.Options()) })
        val padded = XrayConfig.build(
            prof("trojan", "security", " TLS ", "sni", "example.com"),
            XrayConfig.Options())!!
        check("security-padded-normalized",
            padded.contains("\"security\":\"tls\"") && padded.contains("tlsSettings"))
        val paddedType = XrayConfig.build(
            prof("vless", "type", " WS ", "security", "tls", "sni", "example.com"),
            XrayConfig.Options())!!
        check("type-padded-normalized", paddedType.contains("\"network\":\"ws\""))

        // --- Half credentials / empty SS method never silently drop.
        val socksPassOnly = prof("socks", "pass", "synthetic-pass")
        socksPassOnly.credential = ""
        // qa-fixed v3.02 audit supersedes v3.04 throw: password-only
        // SOCKS (socks://:secret@host) is valid and must emit auth,
        // never dial anonymously and never refuse a valid profile.
        val socksPassOnlyCfg = XrayConfig.build(socksPassOnly, XrayConfig.Options())!!
        check("socks-pass-without-user",
            socksPassOnlyCfg.contains("\"pass\":\"synthetic-pass\""))
        check("ss-method-required", throws {
            XrayConfig.build(prof("shadowsocks"), XrayConfig.Options()) })
        val ssOk = XrayConfig.build(
            prof("shadowsocks", "method", "aes-128-gcm"), XrayConfig.Options())!!
        check("ss-method-ok", ssOk.contains("aes-128-gcm"))

        // --- removed outbound validation (vc32700).
        check("removed-not-connectable",
            arrayOf("tuic", "naive", "anytls", "shadowtls").all {
                !prof(it, "sni", "example.com").isConnectable()
            })
        val badPort = prof("vless", "security", "tls", "sni", "example.com")
        badPort.port = 70000
        check("bad-port-not-ready", !badPort.isConnectable())
        val noAddr = prof("vless", "security", "tls"); noAddr.address = " "
        check("no-address-not-ready", !noAddr.isConnectable())

        // Detour hop: unknown security broken; trojan/socks hops fold.
        fun mainWithHop(hop: Profile): Profile {
            val m = prof("vless", "security", "tls", "sni", "example.com")
            m.credential = "11111111-2222-3333-4444-555555555555"
            Profile.foldDetourProfile(m, hop); return m
        }
        check("detour-unknown-security",
            mainWithHop(prof("vless", "security", "foo"))
                .param("detour_broken") == "1")
        val hopPassOnly = prof("socks", "pass", "synthetic-pass")
        hopPassOnly.credential = ""
        check("detour-pass-without-user-builds",
            XrayConfig.build(mainWithHop(hopPassOnly), XrayConfig.Options())!!
                .contains("\"pass\":\"synthetic-pass\""))
        check("detour-trojan-ok",
            XrayConfig.build(mainWithHop(
                prof("trojan", "security", "tls", "sni", "example.com")),
                XrayConfig.Options())!!.contains("\"protocol\":\"trojan\""))

        // --- Xray DNS: private/loopback resolver is unsafe host.
        check("doh-loopback-unsafe", XrayConfig.isUnsafeDnsHost("127.0.0.1"))
        check("doh-lan-unsafe", XrayConfig.isUnsafeDnsHost("192.168.1.1"))
        check("doh-public-safe", !XrayConfig.isUnsafeDnsHost("8.8.8.8"))
        val dnsO = XrayConfig.Options()
        dnsO.dnsServer = "https://8.8.8.8/dns-query"
        check("doh-public-in-config",
            XrayConfig.build(prof("vless", "security", "tls", "sni", "example.com"), dnsO)!!
                .contains("https://8.8.8.8/dns-query"))

        // --- Subscription rebinding: non-global IPv6 refused.
        check("rebind-v6-global-ok",
            Subscription.isPublicResolvedAddress("2606:2800:220:1:248:1893:25c8:1946"))
        check("rebind-v6-unallocated", !Subscription.isPublicResolvedAddress("4000::1"))
        check("rebind-v6-reserved", !Subscription.isPublicResolvedAddress("6000::1"))
        check("rebind-v6-srv6", !Subscription.isPublicResolvedAddress("5f00::1"))
        check("rebind-v6-benchmark", !Subscription.isPublicResolvedAddress("2001:2::1"))
        check("rebind-v6-orchid", !Subscription.isPublicResolvedAddress("2001:20::1"))
        check("rebind-v6-doc3fff", !Subscription.isPublicResolvedAddress("3fff::1"))
        check("rebind-v6-mapped-private",
            !Subscription.isPublicResolvedAddress("::ffff:127.0.0.1"))

        // --- Routing embedded IPv4 canonical only.
        check("expand-mapped-canonical", Routing.expandIpv6("::ffff:127.0.0.1") != null)
        check("expand-mapped-octal-rejected", Routing.expandIpv6("::ffff:0177.0.0.1") == null)
        check("private-mapped-octal",
            Routing.privateLiteralHost("::ffff:0177.0.0.1") || Routing.expandIpv6("::ffff:0177.0.0.1") == null)
        check("expand-normal-v6", Routing.expandIpv6("2606:2800::1") != null)

        // --- Updater: atom host scope, redirect userinfo/port, sums.
        val evilAtom = "<link href=\"https://evil.example/IcyClient/IcyNG/releases/tag/v99.0\"/>" +
            "<link href=\"https://github.com/IcyClient/IcyNG/releases/tag/v3.03\"/>"
        check("atom-host-scoped", Updater.tagFromAtom(evilAtom, true) == "v3.03")
        check("github-redirect-ok",
            Updater.githubRedirect("https://github.com/IcyClient/IcyNG/releases/download/v3.03/x.apk", 200, null) == null)
        check("github-userinfo-refused", throws {
            Updater.githubRedirect("https://user:pass@github.com/x", 200, null) })
        check("github-odd-port-refused", throws {
            Updater.githubRedirect("https://github.com:8443/x", 200, null) })
        check("github-443-ok",
            Updater.githubRedirect("https://github.com:443/x", 200, null) == null)
        // Notify-only: dead sums-install helper is gone.
        check("sums-helper-removed", Updater::class.java.methods.none { it.name == "expectedSha256" })

        // --- Health exchangeHttp: strict TE, header tokens, path.
        fun exchange(resp: String, headers: MutableMap<String?, String?>? = null): String {
            val body = ByteArrayOutputStream()
            Health.exchangeHttp(ByteArrayInputStream(resp.toByteArray(Charsets.UTF_8)),
                ByteArrayOutputStream(), "example.com", 0, "/",
                headers, object : Health.SocksBodySink {
                    override fun write(buf: ByteArray?, off: Int, len: Int): Boolean {
                        body.write(buf, off, len); return true
                    }
                })
            return String(body.toByteArray(), Charsets.UTF_8)
        }
        check("http-chunked-ok", exchange(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n") == "abc")
        check("http-te-gzip-chunked-refused", throws { exchange(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n") })
        check("http-te-gzip-refused", throws { exchange(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc") })
        check("http-cl-ok", exchange(
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc") == "abc")
        val reqOut = ByteArrayOutputStream()
        Health.exchangeHttp(
            ByteArrayInputStream("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".toByteArray()),
            reqOut, "example.com", 0, "/",
            mutableMapOf<String?, String?>("X Bad" to "v", "X-Good" to "v", "X-Ctrl" to "a\u0001b"),
            object : Health.SocksBodySink {
                override fun write(buf: ByteArray?, off: Int, len: Int): Boolean = true
            })
        val req = String(reqOut.toByteArray(), Charsets.UTF_8)
        check("http-header-token-filter",
            req.contains("X-Good: v") && !req.contains("X Bad") && !req.contains("X-Ctrl"))
        check("http-empty-path-refused", throws {
            Health.exchangeHttp(ByteArrayInputStream(ByteArray(0)),
                ByteArrayOutputStream(), "example.com", 0, "", null,
                object : Health.SocksBodySink {
                    override fun write(buf: ByteArray?, off: Int, len: Int): Boolean = true
                }) })

        // SubscriptionFetcher mirrors (Android file: source check).
        val fetcher = read("app/src/main/java/com/ali/icyng/Subscription.kt") // pure reader
        check("fetcher-te-strict", fetcher.contains("unsupported transfer-encoding")
            && fetcher.contains("mergeDupHeader309"))

        println("V304Net: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
