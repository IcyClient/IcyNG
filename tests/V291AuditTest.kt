package com.ali.icyng

object V291AuditTest {
    private var passed = 0
    private var failed = 0

    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }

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

    @JvmStatic fun main(a: Array<String?>?) {
        val base = "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":443,\"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]}}," +
            "{\"tag\":\"direct\",\"protocol\":\"freedom\"}]"
        // dns-in -> direct must not count as routed; proxy rule prepended
        val c1 = build(base + ",\"dns\":{\"servers\":[\"8.8.8.8\"]},\"routing\":{\"rules\":[{\"type\":\"field\",\"inboundTag\":[\"dns-in\"],\"outboundTag\":\"direct\"}]}}")
        check("dns-in-direct-overridden", c1.indexOf("\"inboundTag\":[\"dns-in\"],\"outboundTag\":\"proxy\"") >= 0
            && c1.indexOf("\"inboundTag\":[\"dns-in\"],\"outboundTag\":\"proxy\"")
                < c1.indexOf("\"inboundTag\":[\"dns-in\"],\"outboundTag\":\"direct\""))
        // unscoped tagged localhost replaced; domestic-dns kept by design
        val c2 = build(base + ",\"dns\":{\"servers\":[{\"address\":\"localhost\",\"tag\":\"x\"}]}}")
        check("localhost-unscoped-replaced", !c2.contains("\"address\":\"localhost\""))
        val c3 = build(base + ",\"dns\":{\"servers\":[{\"address\":\"localhost\",\"tag\":\"domestic-dns\"}]}}")
        check("localhost-domestic-kept", c3.contains("\"address\":\"localhost\""))
        // dialMode in wrong place is plain direct
        check("settings-dialmode-not-mech", throwsBuild(
            "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\",\"settings\":{\"dialMode\":\"oob.1\"}}]}"))
        check("stream-dialmode-not-mech", throwsBuild(
            "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\",\"streamSettings\":{\"dialMode\":\"oob.1\"}}]}"))
        check("string-fragment-not-mech", throwsBuild(
            "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\",\"settings\":{\"fragment\":\"x\"}}]}"))
        // dns outbound with public address not reused for port 53
        val c4 = build(base.replace("\"tag\":\"direct\",\"protocol\":\"freedom\"",
            "\"tag\":\"dns-out\",\"protocol\":\"dns\",\"settings\":{\"address\":\"8.8.8.8\"}") + "}")
        check("dns-out-public-not-reused", c4.contains("dns-out-icyng"))
        // Subscription merge: fresh id colliding with manual keeps manual
        val sub = Subscription(); sub.id = "s1"; sub.url = "https://example.com/sub"
        val manual = Profile.parse("vless://11111111-2222-3333-4444-555555555555@example.com:443#m")
        manual!!.manual = true
        val owned = Profile.parse("trojan://pw@old.example.com:443#o")
        owned!!.subscriptionId = "s1"; owned.subscription = sub.url
        val fresh = Profile.parse("vless://11111111-2222-3333-4444-555555555555@example.com:443#f")
        val mr = Subscription.merge(
            mutableListOf<Profile?>(owned, manual), sub, mutableListOf<Profile?>(fresh), "", false)
        var manualKept = false; var sameId = 0
        for (p in mr!!.profiles!!) { if (p!!.id == manual.id) { sameId++; if (p.manual) manualKept = true } }
        check("merge-manual-collision-kept", manualKept && sameId == 1)
        // ExitInfo trace guards
        check("exit-trace-no-ip-no-country",
            ExitInfo.parse("loc=SE\nip=bad")!!.countryCode!!.isEmpty())
        check("exit-trace-dup-rejected",
            ExitInfo.parse("ip=1.2.3.4\nloc=SE\nip=5.6.7.8")!!.ip!!.isEmpty())
        check("exit-zz-unknown",
            ExitInfo.parse("ip=1.2.3.4\nloc=ZZ")!!.countryCode!!.isEmpty())
        check("exit-name-code-mismatch",
            ExitInfo.parse("{\"ip\":\"1.2.3.4\",\"country_name\":\"Sweden\",\"country_code\":\"NL\"}")!!.countryCode!!.isEmpty())
        check("exit-se-ok", "SE" ==
            ExitInfo.parse("ip=1.2.3.4\nloc=SE")!!.countryCode)
        // Aether endpoint parsing
        check("endpoint-truncated-ip-rejected",
            AetherEngine.parseEndpointLog("candidate ok 1111.2.3.4:443")!!.isEmpty())
        check("endpoint-bad-ipv6-rejected",
            AetherEngine.parseEndpointLog("candidate ok [:::]:443")!!.isEmpty()
                && AetherEngine.parseEndpointLog("candidate ok [abcd]:443")!!.isEmpty())
        check("endpoint-good-ipv6",
            "[2001:db8::1]:443" == AetherEngine.parseEndpointLog(
                "candidate ok [2001:db8::1]:443"))
        check("hop-bad-octet-rejected",
            AetherEngine.parseHopEndpointLog(
                "inner endpoint 999.1.2.3:443", true)!!.isEmpty())
        check("split-bad-ipv6", AetherEditor.splitScannedEndpoint("[:::]:443") == null)
        // MiniJson strict
        // qa vc30700: lone-surrogate escape now salvages to
        // U+FFFD (vc30700) instead of killing the whole stored
        // blob; removed from reject list, guarded in V307Test.
        for (bad in arrayOf("+1", "01", "1.", "-.5", "-01",
            "9223372036854775808")) {
            var t = false; try { MiniJson.parse(bad) } catch (e: Exception) { t = true }
            check("minijson-reject-" + bad, t)
        }
        var nan = false
        try { MiniJson.stringify(Double.NaN) } catch (e: Exception) { nan = true }
        check("minijson-write-nan-rejected", nan)
        check("minijson-good-number", (42L).equals(MiniJson.parse("42")))
        // B64 strict
        for (bad in arrayOf("=", "A", "AB=C", "AB+-")) {
            var t = false; try { B64.decode(bad) } catch (e: Exception) { t = true }
            check("b64-reject-" + bad, t)
        }
        check("b64-good", B64.decode("aGk=")!!.contentEquals("hi".toByteArray(Charsets.UTF_8)))
        // Organize same instance twice
        val dup = Profile.parse("vless://11111111-2222-3333-4444-555555555555@example.com:443#d")
        val list: MutableList<Profile?> = mutableListOf(dup, dup)
        val plan = Organize.planCleanup(list)
        check("organize-same-instance-planned", plan!!.toRemove!!.size == 1)
        check("organize-same-instance-applied",
            Organize.applyCleanup(list, plan) == 1 && list.size == 1)
        // Profile export guards
        val e = Profile.parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?sni=a.com#old")
        e!!.params!!.put("sni", "b.com"); e.name = "new"
        e.params!!.put("scanFresh", "1")
        val link = e.toLink()!!
        check("tolink-stale-params", link.contains("b.com") && link.contains("new")
            && !link.contains("scanFresh") && !link.contains("scanfresh"))
        val ae = Profile.parse("aether://example.com:443?protocol=masque#x")
        ae!!.params!!.put("detour_protocol", "vless")
        // qa vc30700: detour params still never travel, but the
        // fail-closed detour_broken marker is now exported.
        check("aether-detour-not-exported",
            !ae.toLink()!!.contains("detour_protocol")
                && ae.toLink()!!.contains("detour_broken=1"))
        println("V291AUDIT $passed PASS $failed FAIL")
        if (failed > 0) System.exit(1)
    }
}
