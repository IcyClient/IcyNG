package com.ali.icyng

import java.io.File

/** vc32800 lags: proxychain/policygroup model + v2rayn 102/2,
 *  hysteria v1 preservation, browser-dialer gate matrix, user
 *  asset SHA-256 storage, drag-reorder moves, native-probe
 *  verdict/log split, RootExec script validation, geo checksum
 *  mismatch, and source guards for drag/cockpit/shortcuts/
 *  always-on/probe-deadline wiring. Synthetic data only; no
 *  engine, network, or root is touched. */
object LagsVc32800Test {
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

    private fun b64(s: String): String =
        java.util.Base64.getEncoder()
            .encodeToString(s.toByteArray(Charsets.UTF_8))

    private fun vless(name: String, host: String): Profile? =
        Profile.parse(
            "vless://11111111-2222-3333-4444-555555555555@" +
                host + ":443?security=tls&type=tcp&sni=" + host +
                "#" + name)

    private fun v2member(index: String, name: String,
            host: String): String =
        "{\"IndexId\":\"" + index + "\",\"ConfigType\":5," +
            "\"Remarks\":\"" + name + "\",\"Address\":\"" + host +
            "\",\"Port\":443,\"Password\":" +
            "\"11111111-2222-3333-4444-555555555555\"," +
            "\"Network\":\"tcp\",\"StreamSecurity\":\"tls\"," +
            "\"Sni\":\"" + host + "\"}"

    private fun throwsWith(block: () -> Unit, needle: String):
            Boolean {
        return try {
            block()
            false
        } catch (e: Exception) {
            (e.message ?: "").contains(needle)
        }
    }

    @JvmStatic fun main(args: Array<String?>?) {
        // ---- proxychain model / connectability / toLink scrub
        val m1 = vless("MemberOne", "one.example.com")
        val m2 = vless("MemberTwo", "two.example.com")
        check("proxychain members parse",
            m1 != null && m2 != null && m1.isConnectable() &&
                m2.isConnectable())
        val chain = Profile()
        chain.protocol = "proxychain"
        chain.name = "ChainOne"
        chain.params!!.put("chainMemberIds",
            m1!!.id + "," + m2!!.id)
        chain.refreshId()
        check("proxychain ordered member ids",
            chain.chainMemberIds() == listOf(m1!!.id, m2!!.id))
        check("proxychain ready", chain.isConnectable())
        check("proxychain badge",
            (chain.badge() ?: "").contains("chain"))
        check("proxychain toLink scrubbed empty",
            (chain.toLink() ?: "x").isEmpty())
        val scrubbed = vless("Scrub", "scrub.example.com")
        scrubbed!!.params!!.put("chainMemberIds",
            m1!!.id + "," + m2!!.id)
        scrubbed!!.params!!.put("chainMembersMissing", "1")
        val scrubLink = scrubbed!!.toLink() ?: ""
        check("toLink scrubs chain member ids",
            !scrubLink.contains("chainMemberIds") &&
                !scrubLink.contains(m1!!.id ?: "none") &&
                !scrubLink.contains("chainMembersMissing"))
        val chainMissing = Profile()
        chainMissing.protocol = "proxychain"
        chainMissing.params!!.put("chainMemberIds",
            m1!!.id + "," + m2!!.id)
        chainMissing.params!!.put("chainMembersMissing", "1")
        check("proxychain missing marker gated",
            chainMissing.connectability() ==
                "unsupported:proxychain-member-missing")
        val chainOne = Profile()
        chainOne.protocol = "proxychain"
        chainOne.params!!.put("chainMemberIds", m1!!.id)
        check("proxychain single member gated",
            chainOne.connectability() ==
                "unsupported:proxychain-members")
        val chainDup = Profile()
        chainDup.protocol = "proxychain"
        chainDup.params!!.put("chainMemberIds",
            m1!!.id + "," + m1!!.id)
        check("proxychain duplicate gated",
            chainDup.connectability() ==
                "unsupported:proxychain-duplicate")
        val chainOpts = XrayConfig.Options()
        chainOpts.chainMembers =
            arrayListOf<Profile?>(m1, m2)
        val chainCfg = XrayConfig.build(chain, chainOpts) ?: ""
        check("proxychain build has both members",
            chainCfg.contains("one.example.com") &&
                chainCfg.contains("two.example.com") &&
                chainCfg.contains("dialerProxy"))
        val chainMissOpts = XrayConfig.Options()
        chainMissOpts.chainMembers =
            arrayListOf<Profile?>(m1, m2)
        chainMissOpts.chainMembersMissing = true
        check("proxychain build missing fails closed",
            throwsWith({ XrayConfig.build(chain, chainMissOpts) },
                "proxychain-member-missing"))
        val hyMember = Profile.parse(
            "hysteria://synthetic@example.com:443#hy1member")
        val chainHy = Profile()
        chainHy.protocol = "proxychain"
        chainHy.params!!.put("chainMemberIds",
            m1!!.id + "," + hyMember!!.id)
        chainHy.refreshId()
        val chainHyOpts = XrayConfig.Options()
        chainHyOpts.chainMembers =
            arrayListOf<Profile?>(m1, hyMember)
        check("proxychain hysteria-v1 member rejected",
            throwsWith({ XrayConfig.build(chainHy, chainHyOpts) },
                "proxychain-member-hysteria-v1"))

        // ---- v2rayn 102: ordered members, partial, all-missing
        val batch = Profile.parseImport(
            "v2rayn://" + b64(v2member("m1", "MemberOne",
                "one.example.com")) + "\n" +
            "v2rayn://" + b64(v2member("m2", "MemberTwo",
                "two.example.com")) + "\n" +
            "v2rayn://" + b64(
                "{\"IndexId\":\"c1\",\"ConfigType\":102," +
                "\"Remarks\":\"ChainOne\",\"ProtoExtraObj\":" +
                "{\"ChildItems\":[\"m2\",\"m1\"]}}"))!!
        var importedChain: Profile? = null
        var importedOne: Profile? = null
        var importedTwo: Profile? = null
        for (p in batch) {
            if (p == null) continue
            if (p.protocol == "proxychain") importedChain = p
            if (p.name == "MemberOne") importedOne = p
            if (p.name == "MemberTwo") importedTwo = p
        }
        check("v2rayn 102 chain imported",
            importedChain != null && importedOne != null &&
                importedTwo != null)
        check("v2rayn 102 ordered members preserved",
            importedChain!!.chainMemberIds() ==
                listOf(importedTwo!!.id, importedOne!!.id) &&
                importedChain.isConnectable())
        val partial = Profile.parseImport(
            "v2rayn://" + b64(v2member("m1", "MemberOne",
                "one.example.com")) + "\n" +
            "v2rayn://" + b64(
                "{\"IndexId\":\"c1\",\"ConfigType\":102," +
                "\"Remarks\":\"ChainPartial\",\"ProtoExtraObj\":" +
                "{\"ChildItems\":[\"m1\",\"ghost\"]}}"))!!
        var partialChain: Profile? = null
        for (p in partial) {
            if (p != null && p.protocol == "proxychain") {
                partialChain = p
            }
        }
        check("v2rayn 102 partial missing marker kept",
            partialChain != null &&
                partialChain.chainMemberIds().size == 1 &&
                partialChain.param("chainMembersMissing") == "1" &&
                partialChain.connectability() ==
                    "unsupported:proxychain-member-missing")
        val orphan = Profile.parseImport(
            "v2rayn://" + b64(
                "{\"IndexId\":\"c1\",\"ConfigType\":102," +
                "\"Remarks\":\"ChainOrphan\",\"ProtoExtraObj\":" +
                "{\"ChildItems\":[\"ghost1\",\"ghost2\"]}}"))!!
        // Finding 37: all-unresolved chain is kept fail-closed
        // with the missing marker, never silently dropped or
        // silently connectable.
        check("v2rayn 102 all-unresolved kept fail-closed",
            orphan.any { it?.protocol == "proxychain" &&
                it.param("chainMembersMissing") == "1" &&
                !it.isConnectable() })

        // ---- v2rayn 2 custom: raw kept, missing marker explicit
        val customRaw = Profile.parseImport(
            "v2rayn://" + b64(
                "{\"IndexId\":\"x1\",\"ConfigType\":2," +
                "\"Remarks\":\"CustRaw\",\"ProtoExtraObj\":" +
                "{\"Config\":{\"outbounds\":[{\"protocol\":" +
                "\"freedom\",\"tag\":\"direct\"}]}}}"))!!
        val cust = customRaw.firstOrNull { it?.protocol == "custom" }
        check("v2rayn 2 custom raw preserved",
            cust != null &&
                (cust.param("rawConfig") ?: "")
                    .contains("freedom") &&
                cust.isConnectable())
        val customMissing = Profile.parseImport(
            "v2rayn://" + b64(
                "{\"IndexId\":\"x2\",\"ConfigType\":2," +
                "\"Remarks\":\"CustMissing\"}"))!!
        val custMiss = customMissing.firstOrNull {
            it?.protocol == "custom" }
        check("v2rayn 2 custom missing marker",
            custMiss != null &&
                custMiss.param("v2raynCustomMissing") == "1" &&
                custMiss.connectability() ==
                    "unsupported:custom-config-missing")

        // ---- hysteria v1: params preserved, real engine
        val hy1 = Profile.parse(
            "hysteria://synthetic-auth@example.com:443" +
                "?obfs=xplus&obfsPassword=synthetic-obfs" +
                "&upmbps=50&downmbps=100&alpn=h3" +
                "&peer=peer.example.com&insecure=1#HY1x")
        check("hy1 parsed with credential",
            hy1 != null && hy1.protocol == "hysteria" &&
                hy1.credential == "synthetic-auth")
        check("hy1 params preserved",
            hy1!!.param("obfs") == "xplus" &&
                hy1!!.param("obfsPassword") == "synthetic-obfs" &&
                hy1!!.param("upmbps") == "50" &&
                hy1!!.param("downmbps") == "100" &&
                hy1!!.param("alpn") == "h3" &&
                hy1!!.param("sni") == "peer.example.com")
        // Real v1 engine: insecure=1 without recorded consent
        // fails closed; with consent + binary present it is
        // ready; without the binary it is explicit-missing.
        check("hy1 insecure needs consent",
            hy1!!.connectability() == "unsupported:insecure" &&
                !hy1!!.isConnectable() &&
                (hy1!!.toLink() ?: "").startsWith("hysteria://"))
        hy1!!.params!!.put("user_allow_insecure", "1")
        check("hy1 binary missing explicit",
            !Hysteria1Engine.available(null) &&
                !Hysteria1Engine.available("") &&
                !Hysteria1Engine.available("/nonexistent-hy1-dir") &&
                File("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
                    .readText()
                    .contains("NR:hysteria1-engine-missing"))
        check("hy1 ready with consent and binary",
            hy1!!.connectability() == "ready" &&
                hy1!!.isConnectable() &&
                XrayConfig.needsEngine(hy1))
        hy1!!.params!!.remove("user_allow_insecure")
        check("hy1 build explicit error",
            throwsWith(
                { XrayConfig.build(hy1, XrayConfig.Options()) },
                "hysteria-v1-engine-hop"))
        val hy1Auth = Profile.parse(
            "hysteria://example.com:443?auth=synthetic-q#hy1q")
        check("hy1 auth query credential",
            hy1Auth != null &&
                hy1Auth.credential == "synthetic-q")

        // ---- browser dialer gate matrix
        fun bdProfile(query: String): Profile? = Profile.parse(
            "vless://11111111-2222-3333-4444-555555555555@" +
                "example.com:443?security=tls&sni=example.com&" +
                query + "#bd")
        check("bd webview ws ready",
            bdProfile("type=ws&path=%2Fws&browserDialer=WebView")!!
                .isConnectable())
        check("bd okhttp xhttp ready",
            bdProfile("type=xhttp&path=%2Fx&browserDialer=okhttp")!!
                .isConnectable())
        check("bd websocket alias ready",
            bdProfile("type=websocket&path=%2Fws" +
                "&browser_dialer=webview")!!.isConnectable())
        check("bd splithttp alias ready",
            bdProfile("type=splithttp&path=%2Fx" +
                "&browserDialer=webview")!!.isConnectable())
        check("bd tcp transport gated",
            bdProfile("type=tcp&browserDialer=WebView")!!
                .connectability() ==
                "unsupported:browser-dialer-transport")
        check("bd grpc transport gated",
            bdProfile("type=grpc&browserDialer=okhttp")!!
                .connectability() ==
                "unsupported:browser-dialer-transport")
        check("bd unknown value gated",
            bdProfile("type=ws&path=%2Fws&browserDialer=bogus")!!
                .connectability() == "unsupported:browser-dialer")
        check("bd off ready",
            bdProfile("type=tcp&browserDialer=0")!!
                .isConnectable() &&
                bdProfile("type=tcp&browserDialer=false")!!
                    .isConnectable())

        // ---- user asset SHA-256 storage round-trip + errors
        val sha = "a".repeat(64)
        val assets = StoreData.parseUserAssets(
            "custom.dat=https://example.com/custom.dat" +
                "#sha256=" + sha.uppercase() + "\n" +
                "plain.dat=https://example.com/plain.dat")
        check("user asset sha parsed lowercase",
            assets.size == 2 &&
                assets[0]!!.sha256 == sha &&
                (assets[1]!!.sha256 ?: "").isEmpty())
        val serialized = StoreData.serializeUserAssets(assets)
        check("user asset sha serialized",
            serialized.contains("#sha256=" + sha))
        val roundTrip = StoreData.parseUserAssets(serialized)
        check("user asset sha round-trip",
            roundTrip.size == 2 &&
                roundTrip[0]!!.name == "custom.dat" &&
                roundTrip[0]!!.url ==
                    "https://example.com/custom.dat" &&
                roundTrip[0]!!.sha256 == sha)
        check("user asset bad sha rejected",
            StoreData.userAssetError("custom.dat",
                "https://example.com/custom.dat", "xyz") ==
                "user-asset-sha256")
        check("user asset internal rejected",
            StoreData.userAssetError("geoip.dat",
                "https://example.com/geoip.dat", sha) ==
                "user-asset-internal")
        check("user asset http rejected",
            StoreData.userAssetError("custom.dat",
                "http://example.com/custom.dat", sha) ==
                "user-asset-url")
        check("user asset valid ok",
            StoreData.userAssetError("custom.dat",
                "https://example.com/custom.dat", sha).isEmpty())

        // ---- drag reorder moves (profiles + locked rules)
        fun namedProfile(id: String): Profile {
            val p = Profile()
            p.id = id
            p.name = id
            p.protocol = "vless"
            return p
        }
        val plist = arrayListOf<Profile?>(
            namedProfile("a"), namedProfile("b"),
            namedProfile("c"))
        check("moveProfileToIndex moves",
            Organize.moveProfileToIndex(plist, "a", 2) &&
                plist.map { it?.id } == listOf("b", "c", "a"))
        check("moveProfileToIndex same index refused",
            !Organize.moveProfileToIndex(plist, "a", 2))
        check("moveProfileToIndex out of range refused",
            !Organize.moveProfileToIndex(plist, "a", 3) &&
                !Organize.moveProfileToIndex(plist, "a", -1) &&
                !Organize.moveProfileToIndex(plist, "ghost", 0))
        fun namedRule(id: String, locked: Boolean):
                Routing.Rule {
            val r = Routing.Rule(id, "direct")
            r.id = id
            r.locked = locked
            return r
        }
        val rlist = arrayListOf<Routing.Rule?>(
            namedRule("r1", false), namedRule("r2", false),
            namedRule("r3", false))
        check("moveRuleToIndex moves",
            Routing.moveRuleToIndex(rlist, "r1", 2) &&
                rlist.map { it?.id } == listOf("r2", "r3", "r1"))
        val lockedList = arrayListOf<Routing.Rule?>(
            namedRule("r1", false), namedRule("r2", true),
            namedRule("r3", false))
        check("moveRuleToIndex crossing locked refused",
            !Routing.moveRuleToIndex(lockedList, "r1", 2) &&
                lockedList.map { it?.id } ==
                    listOf("r1", "r2", "r3"))
        check("moveRuleToIndex locked itself refused",
            !Routing.moveRuleToIndex(lockedList, "r2", 0))

        // ---- Health native probe verdict + log split
        check("probe deadline 12000",
            Health.PROBE_DEADLINE_MS == 12000L)
        check("probe verdict accept",
            Health.nativeProbeVerdict(100L, true, 0) ==
                Health.NativeProbeVerdict.ACCEPT)
        check("probe verdict timeout unanswered",
            Health.nativeProbeVerdict(100L, false, 0) ==
                Health.NativeProbeVerdict.TIMEOUT)
        check("probe verdict quarantine late",
            Health.nativeProbeVerdict(12001L, true, 0) ==
                Health.NativeProbeVerdict.QUARANTINE)
        check("probe verdict cap drops as timeout",
            Health.nativeProbeVerdict(12001L, true,
                Health.PROBE_QUARANTINE_CAP) ==
                Health.NativeProbeVerdict.TIMEOUT &&
                Health.nativeProbeQuarantineFull(
                    Health.PROBE_QUARANTINE_CAP) &&
                !Health.nativeProbeQuarantineFull(
                    Health.PROBE_QUARANTINE_CAP - 1))
        check("probe deadline remaining",
            Health.nativeProbeDeadlineRemainingMs(2000L) ==
                10000L &&
                Health.nativeProbeDeadlineRemainingMs(99999L) == 0L)
        check("splitLogLine bracket tag",
            Health.splitLogLine("[core] hello world") ==
                listOf("core", "hello world"))
        check("splitLogLine colon tag",
            Health.splitLogLine("vpn: connected") ==
                listOf("vpn", "connected"))
        check("splitLogLine plain",
            Health.splitLogLine("plain line here") ==
                listOf("", "plain line here"))
        check("filterLog search",
            Health.filterLog("alpha\nbeta\nalphabet", "alpha")
                .contains("alphabet") &&
                !Health.filterLog("alpha\nbeta", "alpha")
                    .contains("beta"))

        // ---- policygroup pool supplied (unselected group):
        // eligibility excludes hy1/custom/aether/chain/group/
        // removed; build emits a balancer over real members.
        val group = Profile()
        group.protocol = "policygroup"
        group.name = "GroupOne"
        group.params!!.put("policyGroupType", "leastPing")
        group.refreshId()
        m1!!.pingMs = 30L
        m2!!.pingMs = 10L
        val hyPool = Profile.parse(
            "hysteria://synthetic@hy.example.com:443#hy1pool")
        val tuicPool = Profile()
        tuicPool.protocol = "tuic"
        tuicPool.name = "TuicPool"
        tuicPool.address = "tuic.example.com"
        tuicPool.port = 443
        tuicPool.refreshId()
        val poolAll = arrayListOf<Profile?>(
            m1, m2, hyPool, tuicPool, chain, group)
        val members = XrayConfig.policyGroupMembers(group, poolAll)
        check("policygroup members eligible only",
            members.map { it?.id }.toSet() ==
                setOf(m1!!.id, m2!!.id))
        check("policygroup members ping order",
            members.firstOrNull()?.id == m2!!.id)
        val groupOpts = XrayConfig.Options()
        groupOpts.pool = poolAll
        val groupCfg = XrayConfig.build(group, groupOpts) ?: ""
        check("policygroup build balancer over members",
            groupCfg.contains("\"balancers\"") &&
                groupCfg.contains("one.example.com") &&
                groupCfg.contains("two.example.com") &&
                !groupCfg.contains("hy.example.com") &&
                !groupCfg.contains("tuic.example.com"))

        // ---- GeoUpdate checksum mismatch (pure file logic)
        val geoDir = java.nio.file.Files
            .createTempDirectory("icyng-lags-geo").toFile()
        try {
            val dl = File(geoDir, "geoip.dat.download")
            dl.writeText("synthetic-geo-v1")
            val goodSha = Updater.sha256Hex(dl) ?: ""
            check("geo verify sha256",
                goodSha.length == 64 &&
                    Updater.verifySha256(dl, goodSha) &&
                    !Updater.verifySha256(dl, "b".repeat(64)) &&
                    !Updater.verifySha256(dl, ""))
            check("geo install mismatch refused",
                !GeoUpdate.installGeo(geoDir, "geoip.dat", dl,
                    "b".repeat(64)) &&
                    !File(geoDir, "geoip.dat").exists())
            check("geo install match installs",
                GeoUpdate.installGeo(geoDir, "geoip.dat", dl,
                    goodSha) &&
                    File(geoDir, "geoip.dat").readText() ==
                        "synthetic-geo-v1")
            val dl2 = File(geoDir, "geoip2.download")
            dl2.writeText("synthetic-geo-v2")
            check("geo mismatch keeps old file",
                !GeoUpdate.installGeo(geoDir, "geoip.dat", dl2,
                    "c".repeat(64)) &&
                    File(geoDir, "geoip.dat").readText() ==
                        "synthetic-geo-v1")
        } finally {
            geoDir.deleteRecursively()
        }

        // ---- source guards: drag / cockpit / log / keys /
        // root probe / shortcuts / always-on / probe deadline
        val ma = File(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")
            .readText()
        check("guard drag reorder wired",
            ma.contains("dragHandle(") &&
                ma.contains("startDragAndDrop") &&
                ma.contains("installDropTarget") &&
                ma.contains("Organize.moveProfileToIndex(") &&
                ma.contains("Routing.moveRuleToIndex("))
        check("guard single log search share logcat",
            ma.contains("logSearch") &&
                ma.contains("Health.filterLog(") &&
                ma.contains("shareLogFile(") &&
                ma.contains("\"logcat\""))
        check("guard aether keys sheet",
            ma.contains("showAetherKeysSheet("))
        check("guard probe deadline 12000",
            ma.contains("REAL_DELAY_BUDGET_MS") &&
                ma.contains("measureNativeWithDeadline"))
        check("guard proxychain probe resolution",
            ma.contains("chainMembersMissing") &&
                ma.contains("chainMemberIds()"))
        val svc = File(
            "app/src/main/java/com/ali/icyng/IcyVpnService.kt")
            .readText()
        check("guard pool scoped to actual members",
            svc.contains("policyGroupMembers(p,") &&
                svc.contains("NR:proxychain-members-missing"))
        check("guard always-on surface",
            svc.contains("alwaysOn5"))
        val manifest = File("app/src/main/AndroidManifest.xml")
            .readText()
        check("guard manifest always-on + shortcuts",
            manifest.contains(
                "android.net.VpnService.SUPPORTS_ALWAYS_ON") &&
                manifest.contains("android.app.shortcuts") &&
                manifest.contains("@xml/shortcuts"))
        val shortcuts = File("app/src/main/res/xml/shortcuts.xml")
            .readText()
        check("guard shortcuts switch scan start stop",
            shortcuts.contains("android:shortcutId=\"switch\"") &&
                shortcuts.contains("android:shortcutId=\"scan\"") &&
                shortcuts.contains("android:shortcutId=\"start\"") &&
                shortcuts.contains("android:shortcutId=\"stop\"") &&
                shortcuts.contains("SHORTCUT_SWITCH") &&
                shortcuts.contains("SHORTCUT_SCAN"))

        println("LagsVc32800Test: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
