package com.ali.icyng

import java.io.File

/** fix6 removal keeper: Root and Tor are gone -- no code,
 *  display, settings, dependencies or execution paths -- and
 *  stored user data is preserved fail-closed by name, never
 *  silently deleted or rerouted. This file (plus the isolated
 *  RemovedFeatures first-run scrub and the stored-data guards
 *  it asserts) is the only place the removed names may appear. */
object RootTorRemovalGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }
    private fun read(p: String): String =
        try { File(p).readText() } catch (t: Throwable) { "" }

    @JvmStatic fun main(args: Array<String?>?) {
        val k = "app/src/main/java/com/ali/icyng/"
        // Deleted code / scripts / binaries.
        for (gone in listOf(
                k + "RootExec.kt", k + "TorEngine.kt",
                k + "PtArgsGateway.kt",
                "tools/build-lyrebird.sh",
                "tools/patches/lyrebird-unix-socks.patch",
                "app/src/main/jniLibs/lyrebird-SHA256SUMS",
                "app/src/main/assets/tor/geoip",
                "app/src/main/assets/tor/geoip6",
                "tests/TorEngineTest.kt",
                "tests/LyrebirdVersionPtTest.kt",
                "tests/Fix5TorGuardTest.kt")) {
            check("gone $gone", !File(gone).exists())
        }
        for (abi in listOf("arm64-v8a", "armeabi-v7a", "x86_64")) {
            for (lib in listOf("libtor.so", "liblyrebird.so",
                    "libhevsockstun.so")) {
                check("gone $abi/$lib",
                    !File("app/src/main/jniLibs/$abi/$lib").exists())
            }
        }
        // Native lists / pins / docs carry no removed names in
        // code or data. Gate scripts legitimately NAME the
        // removed libraries in comments/docstrings as
        // "unexpected" (that naming documents the rejection
        // gate), so for shell/python/YAML files only comment
        // and docstring text is stripped before the token
        // check; every code line, string literal in code,
        // dependency, pin and doc file is still checked at
        // full strength -- a planted code reference fails.
        val forbidden = listOf("RootExec", "libhevsockstun",
            "TorEngine", "PtArgsGateway", "libtor", "liblyrebird",
            "tor_pt", "--tor")
        fun codeOnly(path: String, text: String): String {
            if (!path.endsWith(".sh") && !path.endsWith(".py") &&
                    !path.endsWith(".yml") &&
                    !path.endsWith(".yaml")) return text
            var t = text
            if (path.endsWith(".py")) {
                // Strip triple-quoted docstrings (module/class/
                // function documentation), never code strings.
                val dq = "\"\"\""
                val sq = "'" + "'" + "'"
                t = Regex(dq + "[\\s\\S]*?" + dq).replace(t, "")
                t = Regex(sq + "[\\s\\S]*?" + sq).replace(t, "")
            }
            // Drop full-line comments only; a token in code
            // before a trailing comment still fails.
            return t.lines()
                .filter { !it.trimStart().startsWith("#") }
                .joinToString("\n")
        }
        for (f in listOf(
                "app/build.gradle", "fetch-cores.sh",
                "build-manual.sh", "tools/check-apk.py",
                "tools/check-native.py", "tools/generate-sbom.py",
                "tools/build-hysteria1.sh", "CONTRIBUTING.md",
                "sbom.json", "NOTICES.md", "NOTICE.md",
                "CREDITS.md", "README.md", "FEATURE-MATRIX.md",
                "docs/ENGINES.md", "docs/DEPENDENCIES.md",
                "docs/UPDATE-SPEC.md",
                "app/src/main/AndroidManifest.xml")) {
            val text = read(f)
            val code = codeOnly(f, text)
            check("clean $f",
                text.isNotEmpty() &&
                    forbidden.none { code.contains(it) })
        }
        val ci = File(".github/workflows").listFiles()
            ?.joinToString("\n") {
                codeOnly(it.name, it.readText()) } ?: ""
        check("clean CI", ci.isNotEmpty() &&
            forbidden.none { ci.contains(it) })
        // Service / UI: no execution or display path remains.
        val svc = read(k + "IcyVpnService.kt")
        check("service no root/tor path",
            !svc.contains("torEngine") && !svc.contains("rootActive") &&
                !svc.contains("cleanupStaleRoot") &&
                !svc.contains("\"su\""))
        check("service root removed named",
            svc.contains("NR:root-removed") &&
                svc.contains("getBool(\"rootMode\", false)"))
        val ma = read(k + "MainActivity.kt")
        check("ui no toggle/selector",
            !ma.contains("rootModeToggle") &&
                !ma.contains("Tor pluggable transport") &&
                !ma.contains("\"tor\", \"Tor\""))
        check("ui removal notice only",
            ma.contains("maybeShowRootRemovedNotice") &&
                ma.contains("root_removed_title") &&
                ma.contains("root_removed_turn_off") &&
                ma.contains("setBoolCommit(\"rootMode\", false)"))
        val storeData = read(k + "StoreData.kt")
        check("rootMode not a typed setting key",
            !storeData.contains("\"rootMode\""))
        // First-run scrub: isolated, bounded, self-deleting.
        val scrub = read(k + "RemovedFeatures.kt")
        check("scrub present bounded",
            scrub.contains("rootStateActive") &&
                scrub.contains("teardown.sh") &&
                scrub.contains("canonicalPath") &&
                scrub.contains("15000L"))
        check("scrub call sites",
            read(k + "IcyApp.kt").contains("RemovedFeatures.scrubAsync") &&
                read(k + "BootReceiver.kt")
                    .contains("RemovedFeatures.scrubAsync"))
        // Strings: tor log strings gone, notice strings in all
        // 5 final locales with exact key parity.
        val res = File("app/src/main/res")
        val folders = res.listFiles()!!.filter {
            it.isDirectory && it.name.startsWith("values") }
        check("5 locales", folders.size == 5)
        val baseKeys = Regex("name=\"([^\"]+)\"")
            .findAll(read("app/src/main/res/values/strings.xml"))
            .map { it.groupValues[1] }.toSet()
        for (folder in folders) {
            val xml = read("app/src/main/res/" + folder.name +
                "/strings.xml")
            check("strings clean " + folder.name,
                !xml.contains("log_tor_starting") &&
                    !xml.contains("log_tor_unavailable") &&
                    !xml.contains("log_tor_probe_failed") &&
                    xml.contains("root_removed_title") &&
                    xml.contains("root_removed_body") &&
                    xml.contains("root_removed_turn_off"))
            val keys = Regex("name=\"([^\"]+)\"")
                .findAll(xml).map { it.groupValues[1] }.toSet()
            check("strings parity " + folder.name,
                keys == baseKeys)
        }
        // Stored tor profile: preserved, named fail-closed,
        // editor round-trip keeps every field.
        val tor = Profile.parse(
            "tor://example.invalid?transport=obfs4" +
                "&exit_country=DE#StoredTor")
        check("stored tor parses retained",
            tor != null && tor.protocol == "tor")
        check("stored tor connect named",
            tor!!.connectability() == "unsupported:tor-removed" &&
                !tor.isConnectable() &&
                Profile.isRemovedProtocol("tor") &&
                Profile.isRemovedLink("tor://example.invalid"))
        check("stored tor not pingable",
            !tor.pingApplicable() && !tor.realDelayApplicable() &&
                !tor.tcpPingApplicable())
        check("tor not creatable",
            !ManualProfile.isSupported("tor"))
        val fields = ManualProfile.fromProfile(tor)!!
        check("stored tor editor validates",
            ManualProfile.validate(fields)!!.isEmpty())
        val rebuilt = Profile.parse(ManualProfile.build(fields))
        check("stored tor editor round-trip",
            rebuilt != null && rebuilt.protocol == "tor" &&
                rebuilt.paramAny("transport") == "obfs4" &&
                rebuilt.paramAny("exit_country") == "DE" &&
                rebuilt.connectability() ==
                    "unsupported:tor-removed")
        // Stored Aether tor_pt: preserved, named fail-closed,
        // no Tor flags ever reach the engine args.
        val ae = Profile()
        ae.protocol = "aether"; ae.id = "id-1"
        ae.params!!["protocol"] = "masque"
        ae.params!!["tor_pt"] = "obfs4"
        check("stored tor_pt connect named",
            ae.connectability() == "unsupported:tor-removed")
        var argsError = ""
        try {
            AetherEngine.buildArgs(ae, "/native", "/state", 40001, 0)
        } catch (e: IllegalStateException) {
            argsError = e.message ?: ""
        }
        check("stored tor_pt args fail closed",
            argsError.contains("unsupported:tor-removed"))
        val aeFields = AetherEditor.fromProfile(ae)!!
        val aeBack = AetherEditor.toProfile(aeFields, ae)!!
        check("stored tor_pt editor round-trip",
            aeFields.torPt == "obfs4" &&
                aeBack.paramAny("tor_pt") == "obfs4")
        ae.manualScan = true
        val scanArgs = AetherEngine.buildArgs(
            ae, "/native", "/state", 40001, 0)!!
        check("scan args carry no tor flags",
            scanArgs.none { (it ?: "").startsWith("--tor") })
        check("route summary has no tor hop",
            !ae.aetherRoute().contains("Tor"))
        // Engine/health remnants.
        val engine = read(k + "AetherEngine.kt")
        check("engine no tor port/capability",
            !engine.contains("sessionTorPort") &&
                !engine.contains("torCapability") &&
                !engine.contains("needsTorBind"))
        val health = read(k + "Health.kt")
        check("health no tor reserve",
            !health.contains("AETHER_TOR"))
        println("RootTorRemovalGuardTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
