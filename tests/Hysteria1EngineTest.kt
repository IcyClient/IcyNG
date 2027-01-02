package com.ali.icyng

import java.io.File

/** Hysteria v1 extra engine: validator, client-config
 *  generation, secret scrubbing, binary gate, gateway hop
 *  wiring. Synthetic data only; no engine process, network,
 *  or binary is touched (binary absence is the honest
 *  default in the source tree). */
object Hysteria1EngineTest {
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

    @JvmStatic fun main(args: Array<String?>?) {
        val hy1 = Profile.parse(
            "hysteria://synthetic-auth@example.com:443" +
                "?obfs=synthetic-obfs&upmbps=50&downmbps=100" +
                "&alpn=h3&peer=peer.example.com#HY1x")
        check("hy1 parsed", hy1 != null &&
            hy1.protocol == "hysteria" &&
            hy1.credential == "synthetic-auth")
        check("hy1 ready", hy1!!.connectability() == "ready" &&
            hy1.isConnectable())
        check("hy1 needs engine", XrayConfig.needsEngine(hy1))

        val cfg = Hysteria1Engine.buildClientConfig(hy1, 19002, "icyhy1", "sessionpass")
        check("cfg server", cfg.contains(
            "\"server\": \"example.com:443\""))
        check("cfg auth_str verbatim", cfg.contains(
            "\"auth_str\": \"synthetic-auth\"") &&
            !cfg.contains("\"auth\":"))
        check("cfg obfs", cfg.contains(
            "\"obfs\": \"synthetic-obfs\""))
        check("cfg speeds", cfg.contains("\"up_mbps\": 50") &&
            cfg.contains("\"down_mbps\": 100"))
        check("cfg alpn+sni", cfg.contains("\"alpn\": \"h3\"") &&
            cfg.contains(
                "\"server_name\": \"peer.example.com\""))
        check("cfg insecure false by default",
            cfg.contains("\"insecure\": false"))
        check("cfg socks5 auth", cfg.contains("\"user\": \"icyhy1\"") && cfg.contains("\"password\": \"sessionpass\""))
        check("cfg socks5 loopback udp", cfg.contains(
            "\"listen\": \"127.0.0.1:19002\"") &&
            cfg.contains("\"disable_udp\": false"))
        check("cfg protocol udp default",
            cfg.contains("\"protocol\": \"udp\""))
        // Generated config must be valid JSON for the engine.
        var jsonOk = true
        try {
            MiniJson.parseObject(cfg)
        } catch (e: Exception) {
            jsonOk = false
        }
        check("cfg valid json", jsonOk)

        // Defaults + aliases + decimal/unit rates.
        val bare = Profile.parse(
            "hysteria://example.com:8443#bare")
        val bareCfg = Hysteria1Engine.buildClientConfig(bare, 19003, "icyhy1", "sessionpass")
        check("cfg defaults", bareCfg.contains("\"up_mbps\": 10") &&
            bareCfg.contains("\"down_mbps\": 50") &&
            !bareCfg.contains("auth_str"))
        val rated = Profile.parse(
            "hysteria://a@example.com:443?up=25.4mbps" +
                "&down=1gbps&protocol=faketcp" +
                "&recv_window_conn=15728640" +
                "&recv_window=67108864" +
                "&disable_mtu_discovery=1#rated")
        val ratedCfg = Hysteria1Engine.buildClientConfig(rated, 19004, "icyhy1", "sessionpass")
        check("cfg rates rounded", ratedCfg.contains(
            "\"up_mbps\": 25") &&
            ratedCfg.contains("\"down_mbps\": 1000"))
        check("cfg faketcp+windows+mtu",
            ratedCfg.contains("\"protocol\": \"faketcp\"") &&
            ratedCfg.contains(
                "\"recv_window_conn\": 15728640") &&
            ratedCfg.contains("\"recv_window\": 67108864") &&
            ratedCfg.contains(
                "\"disable_mtu_discovery\": true"))

        // insecure: imported flag alone is not consent.
        val ins = Profile.parse(
            "hysteria://a@example.com:443?insecure=1#ins")
        check("insecure without consent gated",
            ins!!.connectability() == "unsupported:insecure")
        ins.params!!.put("user_allow_insecure", "1")
        check("insecure with consent ready",
            ins.connectability() == "ready")
        check("cfg insecure only with consent",
            Hysteria1Engine.buildClientConfig(ins, 19005, "icyhy1", "sessionpass")
                .contains("\"insecure\": true"))

        // Validator rejects garbage explicitly.
        check("bad protocol gated", Profile.parse(
            "hysteria://a@example.com:443?protocol=quic#x")!!
            .connectability() == "unsupported:hysteria1-protocol")
        check("bad rate gated", Profile.parse(
            "hysteria://a@example.com:443?upmbps=fast#x")!!
            .connectability() == "unsupported:hysteria1-number")
        check("bad endpoint gated", Profile.parse(
            "hysteria://a@example.com:99999#x") == null ||
            Profile.parse("hysteria://a@example.com:99999#x")!!
                .connectability() != "ready")
        check("non-hy1 gated",
            Hysteria1Engine.validateProfile(
                Profile.parse(
                    "vless://11111111-2222-3333-4444-" +
                        "555555555555@example.com:443#v")) ==
                "unsupported:protocol")

        // JSON escaping of secrets with quotes/backslashes.
        val esc = Profile()
        esc.protocol = "hysteria"
        esc.address = "example.com"
        esc.port = 443
        esc.credential = "a\"b\\c"
        val escCfg = Hysteria1Engine.buildClientConfig(esc, 19006, "icyhy1", "sessionpass")
        var escOk = false
        try {
            val parsed = MiniJson.parseObject(escCfg)
            escOk = MiniJson.str(parsed, "auth_str", "") == "a\"b\\c"
        } catch (e: Exception) {
            escOk = false
        }
        check("cfg secret json-escaped roundtrip", escOk)

        // Log scrubbing removes this profile's secrets.
        val scrubbed = Hysteria1Engine.scrubLogLine(
            "auth synthetic-auth obfs=synthetic-obfs connected",
            listOf("synthetic-auth", "synthetic-obfs"))
        check("log scrub secrets",
            !scrubbed.contains("synthetic-auth") &&
                !scrubbed.contains("synthetic-obfs") &&
                scrubbed.contains("connected"))

        // Binary gate: absent in the source tree, honest false.
        check("binary absent gate",
            !Hysteria1Engine.available(null) &&
                !Hysteria1Engine.available("") &&
                !Hysteria1Engine.available(
                    "/nonexistent-hy1-dir"))
        check("binary name+pin",
            Hysteria1Engine.BINARY == "libhysteria1.so" &&
                Hysteria1Engine.UPSTREAM_VERSION == "v1.3.5")

        // Gateway hop: buildSocksHop emits authenticated
        // loopback SOCKS, never the raw engine listener.
        val opts = XrayConfig.Options()
        opts.engineSocksPort = 19007
        opts.engineSocksUser = "icygw"
        opts.engineSocksPass = "synthetic-gw-pass"
        val hopCfg = XrayConfig.buildSocksHop(19007, opts, hy1) ?: ""
        check("gateway hop config",
            hopCfg.contains("127.0.0.1") &&
                hopCfg.contains("19007") &&
                hopCfg.contains("icygw"))

        // Chain hop (hy1 as first hop) via gateway.
        val main = Profile.parse(
            "vless://11111111-2222-3333-4444-555555555555@" +
                "main.example.com:443?security=tls&type=tcp" +
                "&sni=main.example.com#main")
        val chainOpts = XrayConfig.Options()
        chainOpts.chainProfile = hy1
        chainOpts.engineSocksPort = 19008
        chainOpts.engineSocksUser = "icygw"
        chainOpts.engineSocksPass = "synthetic-gw-pass"
        val chainCfg = XrayConfig.build(main, chainOpts) ?: ""
        check("chain hop gateway config",
            chainCfg.contains("main.example.com") &&
                chainCfg.contains("19008"))

        // Balancer/policy-group pool excludes engine profiles
        // (same rule as Aether/Tor: one gateway, no per-member
        // engine); hy1 main + pool still builds via hop.
        val poolOpts = XrayConfig.Options()
        poolOpts.balancerStrategy = "leastPing"
        poolOpts.pool = arrayListOf<Profile?>(hy1, main)
        val pool = XrayConfig.effectivePool(main, poolOpts)
        check("pool excludes hy1 member",
            pool != null && pool.none {
                it != null && it.protocol == "hysteria" })

        // Source guards: service wiring + gates present.
        fun src(path: String): String =
            try { File(path).readText() } catch (e: Exception) { "" }
        val svc = src(
            "app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        check("service hy1 wiring",
            svc.contains("hysteria1Engine.start") &&
                svc.contains("NR:hysteria1-engine-missing") &&
                svc.contains("hysteria1Active") &&
                svc.contains("hysteria1Engine.waitReady(30000L)"))
        val fetch = src("fetch-cores.sh")
        check("fetch pinned hash gate",
            fetch.contains("HY1_SHA256_arm64_v8a") &&
                fetch.contains("libhysteria1.so"))
        val gradle = src("app/build.gradle")
        check("verifyNativeLibs gate",
            gradle.contains("'libhysteria1.so'"))
        val mainAct = src(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("ping temp engine wiring",
            mainAct.contains("measureHysteria1") &&
                mainAct.contains("Hysteria1Engine.PING_LOCK"))

        // Gate2: silent hy2 conversion explicitly rejected.
        var hy2Threw = ""
        try {
            XrayConfig.build(hy1, XrayConfig.Options())
        } catch (e: Exception) { hy2Threw = e.message ?: "" }
        check("no silent hy2 conversion",
            hy2Threw.contains("hysteria-v1"))
        check("cfg is v1 schema not hy2",
            !cfg.contains("hysteria2") &&
            !cfg.contains("\"version\"") &&
            cfg.contains("\"auth_str\""))
        // Gate2: link round-trip lossless (server/port/auth/
        // SNI/up/down/obfs/alpn), upgrade preserves profile.
        val rt = Profile.parse(hy1.toLink())
        check("link roundtrip lossless",
            rt != null && rt.protocol == "hysteria" &&
            rt.address == hy1.address && rt.port == hy1.port &&
            rt.credential == "synthetic-auth" &&
            rt.param("sni") == "peer.example.com" &&
            rt.param("upmbps") == "50" &&
            rt.param("downmbps") == "100" &&
            rt.param("obfs") == "synthetic-obfs" &&
            rt.param("alpn") == "h3" &&
            rt.connectability() == "ready")
        // Gate2: editor fields round-trip.
        val fields = ManualProfile.fromProfile(hy1)
        check("editor roundtrip fields",
            fields != null && fields.protocol == "hysteria" &&
            fields.address == "example.com" &&
            fields.port == "443" &&
            fields.password == "synthetic-auth" &&
            fields.sni == "peer.example.com")
        // Gate2: proxychain member really runs via gateway
        // hop (service starts the one engine member), never
        // silently skipped: chain config dials gateway port.
        val chainProfile = Profile()
        chainProfile.protocol = "proxychain"
        chainProfile.params!!.put("chainMemberIds",
            main!!.id + "," + hy1.id)
        chainProfile.refreshId()
        val memberOpts = XrayConfig.Options()
        memberOpts.chainMembers = arrayListOf<Profile?>(main, hy1)
        memberOpts.engineSocksPort = 19009
        memberOpts.engineSocksUser = "icygw"
        memberOpts.engineSocksPass = "synthetic-gw-pass"
        var memberCfg = ""
        var memberErr = ""
        try {
            memberCfg = XrayConfig.build(chainProfile, memberOpts) ?: ""
        } catch (e: Exception) { memberErr = e.message ?: "" }
        check("proxychain hy1 member runs or named error",
            memberCfg.contains("19009") ||
            memberErr.contains("hysteria"))
        // Gate2: invalid/incomplete named errors, no fake ready.
        val incomplete = Profile()
        incomplete.protocol = "hysteria"
        incomplete.address = ""
        incomplete.port = 0
        check("incomplete hy1 named error",
            Hysteria1Engine.validateProfile(incomplete) ==
                "unsupported:endpoint" &&
            incomplete.connectability() ==
                "unsupported:endpoint")

        println("Hysteria1EngineTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
