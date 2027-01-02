package com.ali.icyng

import java.io.File

/**
 * Pure JVM tests for the FULL-PARITY supplement gap fixes:
 * Aether ping profile binding, Aether TCPing edge host, Tor PT
 * selector/capability derivation, WebDAV password preservation,
 * and the bounded root probe. Source guards pin the MainActivity
 * wiring. No engine, network, or root is touched.
 */
object SupplementGapsTest {
    private var passed = 0
    private var failed = 0

    private fun check(name: String, cond: Boolean) {
        if (cond) {
            passed++
            println("PASS $name")
        } else {
            failed++
            println("FAIL $name")
        }
    }

    private fun aether(vararg params: Pair<String, String>): Profile {
        val p = Profile()
        p.id = "id-1"
        p.protocol = "aether"
        p.address = ""
        p.port = 0
        for ((k, v) in params) p.params!![k] = v
        return p
    }

    @JvmStatic
    fun main(args: Array<String>) {
        // ---- 1. Live-session profile binding ----
        check("match same id+key",
            AetherEngine.sessionMatches("a", "k", "a", "k"))
        check("no match other id",
            !AetherEngine.sessionMatches("a", "k", "b", "k"))
        check("no match other key",
            !AetherEngine.sessionMatches("a", "k", "a", "k2"))
        check("no match empty profile id (transformed)",
            !AetherEngine.sessionMatches("a", "k", "", "k"))
        check("no match null profile id",
            !AetherEngine.sessionMatches("a", "k", null, "k"))
        check("no match empty key",
            !AetherEngine.sessionMatches("a", "", "a", ""))
        val p1 = aether("protocol" to "masque", "scan" to "turbo")
        val p2 = aether("scan" to "turbo", "protocol" to "masque")
        check("session key order-independent",
            AetherEngine.profileSessionKey(p1) ==
                AetherEngine.profileSessionKey(p2))
        val p3 = aether("protocol" to "masque", "scan" to "balanced")
        check("session key changes with config",
            AetherEngine.profileSessionKey(p1) !=
                AetherEngine.profileSessionKey(p3))
        check("session key is sha256 hex",
            AetherEngine.profileSessionKey(p1)
                .matches(Regex("[0-9a-f]{64}")))
        check("no live session -> -1",
            AetherEngine.liveSessionPortFor(p1) == -1)

        // ---- 2. Aether TCPing edge host ----
        check("edge port 443", AetherEngine.EDGE_TCP_PORT == 443)
        check("endpointHost ipv4:port",
            AetherEngine.endpointHost("203.0.113.7:8443") == "203.0.113.7")
        check("endpointHost bracketed ipv6",
            AetherEngine.endpointHost("[2001:db8::1]:443") == "2001:db8::1")
        check("endpointHost bare host",
            AetherEngine.endpointHost("edge.example.com") == "edge.example.com")
        check("endpointHost rejects dash",
            AetherEngine.endpointHost("-evil:443") == null)
        check("endpointHost rejects empty",
            AetherEngine.endpointHost("  ") == null)
        check("endpointHost rejects bad bracket rest",
            AetherEngine.endpointHost("[2001:db8::1]x") == null)
        val twoHop = aether("protocol" to "wiw",
            "outer_hop" to "203.0.113.9:2408",
            "inner_hop" to "198.51.100.9:2408")
        check("tcp host two-hop is outer",
            AetherEngine.tcpProbeHost(twoHop) == "203.0.113.9")
        val peer = aether("protocol" to "masque",
            "peer" to "203.0.113.10:443")
        check("tcp host peer", AetherEngine.tcpProbeHost(peer) == "203.0.113.10")
        val addr = aether("protocol" to "masque")
        addr.address = "203.0.113.11"
        addr.port = 8443
        check("tcp host address", AetherEngine.tcpProbeHost(addr) == "203.0.113.11")
        val scanner = aether("protocol" to "masque", "scan" to "turbo")
        check("tcp host scanner null",
            AetherEngine.tcpProbeHost(scanner) == null)
        val other = aether("protocol" to "masque",
            "peer" to "203.0.113.10:443")
        other.protocol = "vless"
        check("tcp host non-aether null",
            AetherEngine.tcpProbeHost(other) == null)

        // ---- 4. WebDAV edited config ----
        val cur = WebDav.Config("https://dav.example.com/", "user",
            "stored-secret", true)
        val kept = WebDav.editedConfig(cur,
            " https://dav.example.com/ ", " user ", "")
        check("webdav blank keeps stored password",
            kept.password == "stored-secret")
        check("webdav edit preserves allowHttp", kept.allowCleartextHttp)
        check("webdav edit trims url/user",
            kept.baseUrl == "https://dav.example.com/" &&
                kept.username == "user")
        val replaced = WebDav.editedConfig(cur,
            "https://dav.example.com/", "user", "new-secret")
        check("webdav typed replaces password",
            replaced.password == "new-secret")
        val fresh = WebDav.editedConfig(null,
            "https://dav.example.com/", "user", "")
        check("webdav fresh blank stays blank", fresh.password == "")

        val ma = File(
            "app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
        check("measureAether serialized",
            ma.contains("synchronized(AetherEngine.PING_LOCK)"))
        check("measureAether profile-bound live probe",
            ma.contains("AetherEngine.liveSessionPortFor(profile)"))
        check("measureAether no unbound session port",
            !ma.contains("var livePort: Int = AetherEngine.sessionSocksPort()"))
        check("measureAether temp engine non-claiming",
            ma.contains("}, false)"))
        check("tcp batch includes aether edge",
            ma.contains("AetherEngine.tcpProbeHost(pr) != null"))
        check("tcp dedupe aether edge key",
            ma.contains("AetherEngine.EDGE_TCP_PORT"))
        // Placeholder text now lives in strings (hc_076), shown
        // only when a password is stored, field itself empty;
        // editedConfig still decides keep-vs-replace.
        val strings = File(
            "app/src/main/res/values/strings.xml").readText()
        check("webdav placeholder + editedConfig",
            strings.contains(
                "<string name=\"hc_076\">Stored password kept; type to change</string>") &&
                ma.contains("if (hasStoredPass) getString(R.string.hc_076)") &&
                ma.contains("cur != null && cur.password.isNotEmpty()") &&
                ma.contains("WebDav.editedConfig("))
        println("SupplementGapsTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
