package com.ali.icyng

object V292AuditTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") } else { failed++; println("FAIL $n") }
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
    private fun throws(f: () -> Any?): Boolean {
        try { f(); return false } catch (e: Exception) { return true }
    }

    @JvmStatic fun main(a: Array<String?>?) {
        val proxy = "{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":443,\"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]}}"
        // Case-variant keys (Go JSON case-insensitive last-wins)
        check("case-variant-protocol", throwsBuild(
            "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"Protocol\":\"freedom\",\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":443,\"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]}}]}"))
        check("case-variant-listen", throwsBuild(
            "{\"inbounds\":[{\"tag\":\"socks-in\",\"protocol\":\"mixed\",\"listen\":\"127.0.0.1\",\"Listen\":\"0.0.0.0\",\"port\":10808}],\"outbounds\":[$proxy]}"))
        check("case-variant-routing", throwsBuild(
            "{\"outbounds\":[$proxy],\"Routing\":{\"rules\":[{\"outboundTag\":\"direct\"}]}}"))
        check("case-variant-certificates", throwsBuild(
            "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":443,\"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"Certificates\":[{\"Usage\":\"verify\",\"certificate\":[\"x\"]}]}}}]}"))
        // Companion unscoped catch-all beside decoy frag
        check("companion-unscoped-catchall", throwsBuild(
            "{\"outbounds\":[{\"tag\":\"frag\",\"protocol\":\"freedom\",\"settings\":{\"fragment\":{\"packets\":\"tlshello\"}}},{\"tag\":\"tcp-direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"outboundTag\":\"tcp-direct\"}]}}"))
        // Merge-only freedom: no proxy/frag
        check("merge-only-rejected", throwsBuild(
            "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\",\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"merge\"}]}}}]}"))
        check("plain-freedom-only-rejected", throwsBuild(
            "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\"}]}"))
        // Duplicate injected tags: proxy tagged block + geosite block
        val dupCfg = build("{\"outbounds\":[{\"tag\":\"block\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":443,\"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]}}]}")
        check("no-duplicate-block-tag", dupCfg.split("\"tag\":\"block\"").size - 1 == 1)
        // VMess alterId emitted
        val vm = Profile.parse("vmess://eyJ2IjoiMiIsInBzIjoiYSIsImFkZCI6ImV4YW1wbGUuY29tIiwicG9ydCI6NDQzLCJpZCI6IjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NSIsImFpZCI6NjQsInNjeSI6ImF1dG8iLCJuZXQiOiJ0Y3AiLCJ0eXBlIjoibm9uZSIsInRscyI6IiJ9")
        check("vmess-aid-parsed", vm != null)
        if (vm != null) {
            check("vmess-alterid-rejected", throws { XrayConfig.build(vm, XrayConfig.Options()) })
        }
        // targetStrategy: invalid rejected, stored profile wins
        val ts = Profile.parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?targetStrategy=Bogus99#t")!!
        check("targetstrategy-invalid", throws { XrayConfig.build(ts, XrayConfig.Options()) })
        val ts2 = Profile.parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?targetStrategy=UseIPv6#t")!!
        val o2 = XrayConfig.Options(); o2.targetStrategy = "ForceIPv4"; o2.ipv6 = false
        check("targetstrategy-profile-wins", XrayConfig.build(ts2, o2)!!.contains("UseIPv6") && !(XrayConfig.build(ts2, o2)!!.contains("ForceIPv4")))
        // Identity: trojan password-like UUID case variants differ; vless same
        val t1 = Profile.parse("trojan://AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE@example.com:443#a")!!
        val t2 = Profile.parse("trojan://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@example.com:443#b")!!
        check("trojan-uuid-case-distinct-id", t1.id != t2.id)
        val v1 = Profile.parse("vless://AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE@example.com:443#a")!!
        val v2 = Profile.parse("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@example.com:443#b")!!
        check("vless-uuid-case-same-id", v1.id == v2.id)
        // SS method allowlist
        check("ss-method-fake-rejected", !Profile.isSsMethod("2022-blake3-fake") && !Profile.isSsMethod("x-cfb") && !Profile.isSsMethod("rc4"))
        check("ss-method-real-ok", Profile.isSsMethod("aes-256-gcm") && Profile.isSsMethod("2022-blake3-aes-256-gcm"))
        // Clash YAML removed: not imported, truncated+invalid
        val clash = Profile.parseImportResult(
            "proxies:\n- name: c1\ntype: vmess\nserver: example.com\nport: 443\nuuid: 11111111-2222-3333-4444-555555555555\ntls: yes\n")!!
            check("clash-yaml-not-imported", clash.profiles!!.isEmpty() && clash.truncated && clash.invalid >= 1)
            // Detour not leaked in export, preserved on manual edit
            val det = Profile.parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?detour_hop=trojan%3A%2F%2Fsecretpw%40hop.example.com%3A443#d")
            if (det != null) {
            val link = det.toLink()!!
            check("detour-not-in-export", !link.contains("secretpw"))
            val f = ManualProfile.fromProfile(det)!!
            val edited = ManualProfile.toEditedProfile(f)
            check("detour-preserved-on-edit", edited != null &&
            edited.params!!.containsKey("detour_hop"))
            } else check("detour-parse", false)
            // Feedback redaction
            val fb = Feedback.sanitize("host sub.example.xyz hwid=ABC123DEF456 link https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dsecret1 dev device_id: XYZ-999")!!
            check("feedback-redacts", !fb.contains("sub.example.xyz") && !fb.contains("ABC123DEF456") &&
            !fb.contains("secret1") && !fb.contains("XYZ-999"))
            // CertGen strict PEM
            val pem1 = CertGen.generate("example.com")!!.certPem!!
            check("certgen-appended-rejected", CertGen.info(pem1 + pem1)!!.fingerprint!!.isEmpty()
            && CertGen.info(pem1)!!.fingerprint!!.isNotEmpty())
            // ExitInfo UK / full names
            check("exit-uk-name", ExitInfo.parse("{\"ip\":\"1.2.3.4\",\"country_name\":\"UK\"}")!!.countryCode == "GB")
            check("exit-usa-name", ExitInfo.parse("{\"ip\":\"1.2.3.4\",\"country_name\":\"United States of America\"}")!!.countryCode == "US")
            check("exit-uk-code", ExitInfo.parse("{\"ip\":\"1.2.3.4\",\"country_code\":\"UK\"}")!!.countryCode == "GB")
            // normalizeRegion full name / UK
            check("region-sweden", AetherEngine.normalizeRegion("Sweden") == "SE")
            check("region-uk", AetherEngine.normalizeRegion("UK") == "GB")
            // Endpoint log scan-on + failure line
            check("endpoint-scan-on", AetherEngine.parseEndpointLog(
            "candidate ok 999.1.1.1:443 candidate ok 1.2.3.4:443") == "1.2.3.4:443")
            check("endpoint-failed-line", AetherEngine.parseEndpointLog(
            "candidate failed 1.2.3.4:443")!!.isEmpty())
            // Health delay URL validation
            check("delay-url-cr-rejected", Health.realDelayUrl("https://example.com/\rX: y") != "https://example.com/\rX: y")
            check("delay-url-bad-port", !Health.realDelayUrl("https://example.com:99999/")!!.contains("99999"))
            // Updater
            check("updater-rc-prerelease", Updater.isPrereleaseTag("v2.93rc1"))
            check("updater-rc-lower", Updater.compareVersions("v2.93rc1", "v2.93") < 0)
            check("updater-pending-helper-removed", Updater::class.java.methods.none { it.name == "pendingDecision" })
            check("updater-signer-helper-removed", Updater::class.java.methods.none { it.name == "sameSigner" })
            val rel = Updater.Release(); rel.tag = "v2.93"
        val aBeta = Updater.Asset(); aBeta.name = "IcyNG-v2.93-beta-arm64-v8a.apk"; aBeta.url = "https://example.com/b.apk"
        val aStable = Updater.Asset(); aStable.name = "IcyNG-v2.93-arm64-v8a.apk"; aStable.url = "https://example.com/s.apk"
        rel.assets!!.add(aBeta); rel.assets!!.add(aStable)
        val picked = Updater.selectAsset(rel, "arm64-v8a")
        check("updater-stable-asset", picked != null && picked.name == aStable.name)
        check("updater-sha-helper-removed", Updater::class.java.methods.none { it.name == "expectedSha256" })
        // WarpKeys validation
        check("warp-bad-endpoint", throws {
            WarpKeys.warpWireGuardProfile("evil.example.com:99999?x=1", intArrayOf(0, 0, 0), "172.16.0.2/32") })
        check("warp-bad-reserved", throws {
            WarpKeys.warpWireGuardProfile("example.com:2408", intArrayOf(300, -1, 0), "172.16.0.2/32") })
        check("warp-bad-cidr", throws {
            WarpKeys.warpWireGuardProfile("example.com:2408", intArrayOf(0, 0, 0), "not-a-cidr") })
        // AetherEditor write-backs + preview redaction
        val af = AetherEditor.Fields()
        af.protocol = "masque"; af.sni = "chatgpt.com"; af.ech = true
        af.obfuscation = "gfw"; af.exitNode = "MyNode-1"; af.decoySni = "www.google.com"
        val ap = AetherEditor.toProfile(af, null)!!
        check("aether-profile-built", ap != null)
        val af2 = AetherEditor.Fields()
        af2.extra!!.put("upstream", "socks5://user:secretpass@127.0.0.1:1080")
        val prev = AetherEditor.previewCommand(af2)!!
        check("aether-preview-no-secret", !prev.contains("secretpass"))
        println("V292AuditTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
