package com.ali.icyng

import java.io.File

// vc33000 fix2 keeper (reaudit Group A): defects
// 1,2,21,22,44,45,46,47,49,60,61,62,63,64,65.
object V33000Fix2GroupATest {
    private fun prof(proto: String, addr: String, port: Int): Profile {
        val p = Profile()
        p.protocol = proto; p.address = addr; p.port = port
        p.name = proto
        p.credential = "11111111-1111-1111-1111-111111111111"
        p.refreshId()
        return p
    }
    private fun throwsMsg(block: () -> Any?): String {
        return try { block(); "" }
        catch (e: IllegalArgumentException) { e.message ?: "iae" }
    }

    @JvmStatic fun main(args: Array<String>) {
        var passed = 0; var failed = 0
        fun check(name: String, ok: Boolean) {
            if (ok) passed++ else { failed++; println("FAIL $name") }
        }
        val xc = File("app/src/main/java/com/ali/icyng/XrayConfig.kt")
            .readText()

        // 1: main consent does not spread to chain member.
        val main1 = prof("vless", "example.com", 443)
        main1.params!!.put("security", "tls")
        main1.params!!.put("pinSHA256", "a".repeat(64))
        val chain1 = prof("trojan", "hop.example", 443)
        chain1.credential = "pass"
        chain1.params!!.put("security", "tls")
        chain1.params!!.put("allowInsecure", "1")
        val o1 = XrayConfig.Options(); o1.chainProfile = chain1
        val probe1 = XrayConfig.buildProbe(main1, o1, true) ?: ""
        check("1-no-consent-spread",
            probe1.contains("hop.example")
                && !probe1.contains("allowInsecure"))
        check("1-source-per-member",
            xc.contains("Only this member's own consent survives"))
        // Main consent still reaches the main profile itself:
        // insecure main + consent + no pin fails explicitly.
        val main1b = prof("vless", "example.com", 443)
        main1b.params!!.put("security", "tls")
        main1b.params!!.put("allowInsecure", "1")
        check("1-main-consent-applied",
            throwsMsg {
                XrayConfig.buildProbe(main1b, XrayConfig.Options(), true)
            }.contains("allowInsecure removed"))
        check("1-main-no-consent-builds",
            (XrayConfig.buildProbe(main1b, XrayConfig.Options(), false)
                ?: "").contains("example.com"))

        // 2: Aether engine member only as final direct hop.
        fun aetherEngine(id: String): Profile {
            val a = prof("aether", "", 0)
            a.id = id
            a.params!!.put("protocol", "masque")
            return a
        }
        fun chainOf(members: List<Profile>): Pair<Profile, XrayConfig.Options> {
            val pc = prof("proxychain", "", 0)
            pc.params!!.put("chainMemberIds",
                members.joinToString(",") { it.id ?: "" })
            pc.refreshId()
            val o = XrayConfig.Options()
            o.chainMembers = ArrayList(members)
            o.engineSocksPort = 19001
            o.engineSocksUser = "icyng"; o.engineSocksPass = "testpass123456"
            o.loopbackUser = "icyng"; o.loopbackPass = "testpass123456"
            return pc to o
        }
        val exit2 = prof("vless", "exit.example", 443)
        exit2.params!!.put("security", "tls"); exit2.refreshId()
        val mid2 = prof("vless", "mid.example", 443)
        mid2.params!!.put("security", "tls"); mid2.refreshId()
        val (pcBad, oBad) = chainOf(
            listOf(mid2, aetherEngine("ae-mid"), exit2))
        check("2-aether-mid-rejected",
            throwsMsg { XrayConfig.build(pcBad, oBad) }
                .contains("unsupported:proxychain-aether-position"))
        val (pcExit, oExit) = chainOf(
            listOf(mid2, aetherEngine("ae-exit")))
        check("2-aether-exit-rejected",
            throwsMsg { XrayConfig.build(pcExit, oExit) }
                .contains("unsupported:proxychain-aether-position"))
        val (pcOk, oOk) = chainOf(
            listOf(aetherEngine("ae-first"), exit2))
        check("2-aether-final-hop-ok",
            (XrayConfig.build(pcOk, oOk) ?: "")
                .contains("exit.example"))

        // 21: generic tunnel dropped, MITM tunnel kept.
        fun custom(raw: String): Profile {
            val c = prof("custom", "", 0)
            c.params!!.put("rawConfig", raw); c.refreshId()
            return c
        }
        val base21 = "\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}]"
        val o21 = XrayConfig.Options()
        o21.loopbackUser = "icyng"; o21.loopbackPass = "testpass123456"
        val genericTunnel = XrayConfig.build(custom(
            "{\"inbounds\":[{\"tag\":\"t\",\"protocol\":\"tunnel\",\"port\":11666,\"settings\":{\"address\":\"8.8.8.8\",\"port\":443}}],$base21}"),
            o21) ?: ""
        check("21-generic-tunnel-dropped",
            !genericTunnel.contains("\"tunnel\""))
        val mitmTunnel = XrayConfig.build(custom(
            "{\"inbounds\":[{\"tag\":\"tls-decrypt\",\"protocol\":\"tunnel\",\"port\":11666,\"settings\":{\"rewritePort\":443,\"followRedirect\":true},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"certificates\":[{\"usage\":\"issue\",\"certificateFile\":\"mycert.crt\",\"keyFile\":\"mycert.key\"}]}}}],$base21}"),
            o21) ?: ""
        check("21-mitm-tunnel-kept",
            mitmTunnel.contains("\"tunnel\"")
                && mitmTunnel.contains("mycert.crt"))

        // 22: non-A/AAAA DNS blocked, never direct.
        val dnsCfg = XrayConfig.build(
            prof("vless", "example.com", 443),
            XrayConfig.Options()) ?: ""
        check("22-dns-block-not-direct",
            dnsCfg.contains("\"action\":\"return\",\"rCode\":5")
                && !dnsCfg.contains(
                    "\"qType\":\"1,28\"},{\"action\":\"direct\"}"))

        // 44: fragment delay cap.
        val ad = AntiDpi(); ad.fragmentEnabled = true
        ad.fragmentDelays = "10-100000"
        check("44-fragment-delay-capped",
            ad.validate()!!.contains("bad-fragment-delays"))
        ad.fragmentDelays = "10-2000"
        check("44-fragment-delay-ok",
            !ad.validate()!!.contains("bad-fragment-delays"))

        // 45: practical caps.
        val he = prof("vless", "example.com", 443)
        he.params!!.put("security", "tls")
        he.params!!.put("happyEyeballs",
            "{\"tryDelayMs\":999999,\"interleave\":2,\"maxConcurrentTry\":8}")
        check("45-happy-eyeballs-capped",
            throwsMsg { XrayConfig.build(he, XrayConfig.Options()) }
                .contains("happyEyeballs"))
        val tut = prof("vless", "example.com", 443)
        tut.params!!.put("security", "tls")
        tut.params!!.put("tcpUserTimeout", "999999999")
        check("45-tcp-user-timeout-capped",
            throwsMsg { XrayConfig.build(tut, XrayConfig.Options()) }
                .contains("tcpUserTimeout"))
        check("45-xhttp-caps",
            throwsMsg {
                XrayConfig.validatedXhttpExtra(
                    "{\"xmux\":{\"maxConcurrency\":100000}}")
            }.isNotEmpty()
                && throwsMsg {
                    XrayConfig.validatedXhttpExtra(
                        "{\"scStreamUpServerSecs\":\"10-999999\"}")
                }.isNotEmpty()
                && XrayConfig.validatedXhttpExtra(
                    "{\"xmux\":{\"maxConcurrency\":8}}") != null)

        // 46: buildSocksHop fail-closed.
        check("46-hop-no-creds",
            throwsMsg {
                XrayConfig.buildSocksHop(19001, XrayConfig.Options())
            }.contains("credentials required"))
        val o46 = XrayConfig.Options()
        o46.engineSocksUser = "icyng"
        o46.engineSocksPass = "testpass123456"
        o46.loopbackUser = "icyng"; o46.loopbackPass = "testpass123456"
        check("46-hop-bad-port",
            throwsMsg { XrayConfig.buildSocksHop(0, o46) }
                .isNotEmpty()
                && throwsMsg { XrayConfig.buildSocksHop(70000, o46) }
                    .isNotEmpty())
        check("46-hop-ok-authenticated",
            (XrayConfig.buildSocksHop(19001, o46) ?: "")
                .contains("icyng"))

        // 47: untagged proxy gets catch-all.
        val untagged = XrayConfig.build(custom(
            "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{}},{\"tag\":\"block\",\"protocol\":\"block\"}],\"routing\":{\"rules\":[{\"port\":\"0-65535\",\"outboundTag\":\"block\"}]}}"),
            o21) ?: ""
        check("47-untagged-catchall",
            untagged.contains("icyng-proxy"))

        // 49: WarpKeys endpoint/CIDR/key validation.
        check("49-warp-bad-host",
            throwsMsg {
                WarpKeys.warpWireGuardProfile(
                    "bad_host!.example:2408", null, "172.16.0.2/32")
            }.isNotEmpty())
        check("49-warp-bad-cidr6",
            throwsMsg {
                WarpKeys.warpWireGuardProfile(
                    "example.com:2408", null, "zzzz::1/128")
            }.isNotEmpty()
                && throwsMsg {
                    WarpKeys.warpWireGuardProfile(
                        "example.com:2408", null, "172.16.0.2/33")
                }.isNotEmpty())
        check("49-warp-ok",
            WarpKeys.warpWireGuardProfile(
                "engage.cloudflareclient.com:2408",
                intArrayOf(1, 2, 3), "172.16.0.2/32,2606:4700::2/128")
                != null)
        check("49-warp-masque-key-shape",
            throwsMsg {
                WarpKeys.warpMasqueProfile(
                    "162.159.198.2:443", "172.16.0.2/32", "aGVsbG8=")
            }.isNotEmpty())

        // 60: decorative pin does not pass gate.
        val pinHex = "b".repeat(64)
        val ssPin = Profile.parse(
            "ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388" +
                "?security=none&allowInsecure=1&pcs=$pinHex#ss")
        check("60-ss-pin-without-tls-decorative",
            ssPin != null && ssPin.pinDecorative()
                && !ssPin.isConnectable())
        val socksSpki = prof("socks", "example.com", 1080)
        socksSpki.params!!.put("security", "tls")
        socksSpki.params!!.put("allowInsecure", "1")
        socksSpki.params!!.put("spkiSHA256",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        check("60-socks-spki-decorative",
            socksSpki.pinDecorative())
        val socksCert = prof("socks", "example.com", 1080)
        socksCert.params!!.put("security", "tls")
        socksCert.params!!.put("pcs", pinHex)
        check("60-socks-cert-pin-applied",
            !socksCert.pinDecorative())
        val wgPin = prof("wireguard", "example.com", 51820)
        wgPin.params!!.put("security", "tls")
        wgPin.params!!.put("pcs", pinHex)
        check("60-wireguard-pin-decorative", wgPin.pinDecorative())

        // 61: gallery multi-QR same as camera.
        val px1 = QrDecode.encodeQrPixels(
            "vless://one.example", 200)
        val px2 = QrDecode.encodeQrPixels(
            "vless://two.example", 200)
        val both = IntArray(400 * 200)
        for (y in 0 until 200) {
            System.arraycopy(px1, y * 200, both, y * 400, 200)
            System.arraycopy(px2, y * 200, both, y * 400 + 200, 200)
        }
        val multi = QrDecode.decodePixels(both, 400, 200) ?: ""
        check("61-gallery-multi-qr",
            multi.contains("one.example")
                && multi.contains("two.example"))

        // 62: merge/cleanup preserve user name + provenance.
        val existing = prof("vless", "keep.example", 443)
        existing.name = "My Name"
        existing.params!!.put("userName", "1")
        existing.manual = false; existing.refreshId()
        val incoming = prof("vless", "keep.example", 443)
        incoming.name = "Sub Name"
        incoming.manual = false
        incoming.subscriptionId = "sub-1"
        incoming.id = existing.id
        val merged = Organize.mergeImport(
            arrayListOf(existing), arrayListOf(incoming))
        val kept = merged!!.profiles!![0]!!
        check("62-merge-keeps-user-name",
            kept.name == "My Name"
                && kept.param("userName") == "1"
                && kept.subscriptionId == "sub-1")
        val dupA = prof("vless", "dup.example", 443)
        dupA.name = "Sub"; dupA.manual = false; dupA.refreshId()
        val dupB = prof("vless", "dup.example", 443)
        dupB.name = "Mine"; dupB.manual = true
        dupB.params!!.put("userName", "1")
        dupB.subscriptionId = "sub-9"; dupB.id = dupA.id
        val list62 = arrayListOf<Profile?>(dupA, dupB)
        val plan62 = Organize.planCleanup(list62)
        Organize.applyCleanup(list62, plan62)
        check("62-cleanup-keeps-user-name",
            list62.size == 1
                && list62[0]!!.name == "Mine"
                && list62[0]!!.subscriptionId == "sub-9")

        // 63: differing aliases survive manual edit round-trip.
        val aliasP = Profile.parse(
            "vless://11111111-2222-3333-4444-555555555555" +
                "@example.com:443?security=tls&sni=a.example" +
                "&serverName=b.example&peer=c.example#x")
        val fields = ManualProfile.fromProfile(aliasP)
        check("63-aliases-kept-in-extra",
            fields!!.extraParams!!.containsKey("serverName")
                && fields.extraParams!!.containsKey("peer")
                && fields.sni == "a.example")
        val edited = ManualProfile.toEditedProfile(fields)
        check("63-aliases-survive-save",
            edited != null
                && edited.param("serverName") == "b.example"
                && edited.param("peer") == "c.example")

        // 64: internal metadata never exports.
        val exp = prof("vless", "example.com", 443)
        exp.params!!.put("security", "tls")
        exp.params!!.put("userName", "1")
        exp.params!!.put("freeAlsoIn", "Source A")
        exp.params!!.put("inner_hop_seen", "1.2.3.4:443")
        exp.rawLink = ""
        val link64 = exp.toLink() ?: ""
        check("64-export-scrubs-internal",
            !link64.contains("userName")
                && !link64.contains("freeAlsoIn")
                && !link64.contains("inner_hop_seen"))
        val ae64 = prof("aether", "example.com", 443)
        ae64.params!!.put("protocol", "masque")
        ae64.params!!.put("userName", "1")
        ae64.params!!.put("freeAlsoIn", "Source A")
        val aeLink = ae64.toLink() ?: ""
        check("64-aether-export-scrubs-internal",
            !aeLink.contains("userName")
                && !aeLink.contains("freeAlsoIn"))

        // 65: host validation uniform across protocols.
        check("65-ss-bad-host",
            Profile.parse(
                "ss://YWVzLTI1Ni1nY206cGFzcw@bad_host!.example:8388#x")
                == null)
        check("65-masque-bad-host",
            Profile.parse("masque://bad_host!.example:443#x") == null)
        check("65-aether-bad-host",
            Profile.parse("aether://bad_host!.example:443#x") == null)
        check("65-tor-bad-host",
            Profile.parse("tor://bad_host!.example:443#x") == null)
        check("65-good-hosts-normalized",
            Profile.parse("masque://EXAMPLE.com.:443#x")
                ?.address == "example.com")

        println("V33000Fix2GroupATest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
