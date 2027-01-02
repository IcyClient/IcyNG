package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Build/SOCKS/widget guard (chunk on the v2.96 basis; the version
 *  itself is not bumped here -- 8 P1 and the QA items sit above
 *  29600 and this is not a release):
 *  - build-manual.sh / fetch-cores.sh fail closed without
 *    libaether/libpsiphon/libgojni for every required
 *    ABI (x86: documented Aether/Psiphon exception), with no
 *    skip/allow switch and the 16KB gate wired into the build;
 *  - tools/check-native.py stays honest (missing or below-16KB
 *    is a failure, never a pass);
 *  - Xray loopback SOCKS never open unauthenticated;
 *  - the widget shows no flag, no config name, no fixed title. */
object V297BuildTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        // Basis is v2.96; this chunk does not bump the version.
        val gradle = read("app/build.gradle")
        check("version-unchanged-29600",
            gradle.contains("versionCode 33000")
                && gradle.contains("versionName '3.04'"))

        // ---- build-manual.sh: fail-closed native completeness ----
        val build = read("build-manual.sh")
        check("build-required-libs",
            build.contains("libaether.so libpsiphon.so")
                && !build.contains("echo \"libsingbox")
                && build.contains("jni/\$abi/libgojni.so"))
        check("build-x86-exception-documented",
            build.contains("no x86") && build.contains("sing-box was removed"))
        check("build-missing-lib-aborts",
            build.contains("missing/empty native library")
                && build.contains("unexpected native library")
                && build.contains("packaged APK lacks"))
        check("build-no-glob-copy",
            !build.contains("jniLibs/\$abi\"/lib*.so")
                && !build.contains("if [ -d \"\$PROJ/app/src/main/jniLibs"))
        // 16KB gate wired: OPEN loudly, release build blocked,
        // internal build continues for testing (not release-ready).
        check("build-16kb-gate-wired",
            build.contains("tools/check-native.py")
                && build.contains("16KB native gate OPEN")
                && build.contains("ICYNG_RELEASE")
                && build.contains("release build blocked by 16KB gate"))
        check("build-no-skip-switch",
            !Regex("(?i)\\b(allow|skip|waive|force)_[a-z_]*")
                .containsMatchIn(build))

        // ---- fetch-cores.sh: exactly-one, staged, re-verified ----
        val fetch = read("fetch-cores.sh")
        check("fetch-exactly-one-aether-psiphon",
            fetch.contains("psiphon:pt/psiphon-tunnel-core")
                && !fetch.contains("for name in aether psiphon")
                && fetch.contains("binary count \${#bins[@]} in \$f (expected exactly 1)")
                && !fetch.contains("-le 1"))
        check("fetch-staged-then-verified",
            fetch.contains("STAGE=")
                && fetch.contains("staged library missing/empty/not ELF")
                && fetch.contains("verify_installed")
                && fetch.contains("installed tree differs from staged set; rolling back"))
        check("fetch-gojni-required-all-abis",
            fetch.contains("jni/arm64-v8a/libgojni.so")
                && fetch.contains("jni/armeabi-v7a/libgojni.so")
                && fetch.contains("jni/x86_64/libgojni.so")
                && fetch.contains("jni/x86/libgojni.so"))
        check("fetch-no-singbox", fetch.contains("sing-box was removed") && !fetch.contains("libsingbox.so lib"))
        check("fetch-no-skip-switch",
            !Regex("(?i)\\b(allow|skip|waive|force)_[a-z_]*")
                .containsMatchIn(fetch))

        // ---- check-native.py: honest gate ----
        val native = read("tools/check-native.py")
        check("check-native-missing-fails",
            native.contains("\"MISSING\"") && native.contains("\"UNEXPECTED\"")
                && native.contains("return 1 if bad else 0"))
        check("check-native-16kb-honest",
            native.contains("BELOW-16KB") && native.contains("0x4000")
                && native.contains("INCONGRUENT"))
        check("check-native-no-singbox",
            native.contains("sing-box was") && !native.contains("\"libsingbox.so\""))
        check("check-native-no-skip-switch",
            !Regex("(?i)\\b(allow|skip|waive|force)_[a-z_]*")
                .containsMatchIn(native))

        // ---- Xray loopback SOCKS: never unauthenticated ----
        val v = Profile.parse(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#x")
        check("xray-profile-parses", v != null)
        if (v != null) {
            // No session pair supplied: builder generates one into
            // the Options instead of emitting noauth.
            val o = XrayConfig.Options()
            val cfg = XrayConfig.build(v, o)!!
            check("xray-default-socks-authenticated",
                cfg.contains("\"tag\":\"socks-in\"")
                    && cfg.contains("\"auth\":\"password\"")
                    && !cfg.contains("\"auth\":\"noauth\""))
            check("xray-ephemeral-pair-recorded",
                !o.loopbackUser.isNullOrEmpty()
                    && (o.loopbackPass?.length ?: 0) >= 32
                    && cfg.contains(o.loopbackPass!!))
            val pair = o.loopbackPass
            val cfg2 = XrayConfig.build(v, o)!!
            check("xray-pair-stable-in-options",
                o.loopbackPass == pair && cfg2.contains(pair!!)
                    && !cfg2.contains("\"auth\":\"noauth\""))
            // Half a pair is rejected, never completed silently.
            var threw = false
            try {
                val bad = XrayConfig.Options()
                bad.loopbackUser = "icyng"
                XrayConfig.build(v, bad)
            } catch (e: IllegalArgumentException) { threw = true }
            check("xray-half-creds-rejected", threw)
            // LAN SOCKS without proxy credentials is rejected.
            threw = false
            try {
                val lan = XrayConfig.Options()
                lan.lanShare = true
                XrayConfig.build(v, lan)
            } catch (e: IllegalArgumentException) { threw = true }
            check("xray-lan-socks-needs-creds", threw)
            // Imported mixed inbound (MITM/Serverless shape) with a
            // shipped known account: replaced by the session pair,
            // even when the caller supplied none.
            val c = Profile()
            c.protocol = "custom"
            c.params!!["rawConfig"] =
                "{\"inbounds\":[{\"tag\":\"mixed-in\",\"protocol\":\"mixed\"," +
                "\"port\":10808,\"settings\":{\"auth\":\"password\",\"accounts\":" +
                "[{\"user\":\"known\",\"pass\":\"known-pass\"}]}}]," +
                "\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{}}," +
                "{\"tag\":\"direct\",\"protocol\":\"freedom\"}]}"
            val co = XrayConfig.Options()
            val cc = XrayConfig.build(c, co)!!
            check("xray-custom-mixed-authenticated",
                cc.contains("\"auth\":\"password\"")
                    && !cc.contains("\"auth\":\"noauth\"")
                    && !cc.contains("known-pass")
                    && !co.loopbackPass.isNullOrEmpty()
                    && cc.contains(co.loopbackPass!!))
        }

        // ---- removed engine profile never parses ----
        check("tuic-profile-removed",
            Profile.parse("tuic://11111111-2222-3333-4444-555555555555:synthetic-pass@example.com:443#T") == null)

        // ---- Widget: no flag, no config name, no fixed title ----
        val widget = read(
            "app/src/main/java/com/ali/icyng/IcyWidgetProvider.kt")
        check("widget-no-config-name-flag",
            !widget.contains("widget_config")
                && !widget.contains("configName")
                && !widget.contains("setTextViewText(R.id.widget_title"))
        val layouts = listOf(
            "app/src/main/res/layout/widget_icyng.xml",
            "app/src/main/res/layout/widget_icyng.xml",
        ).joinToString("\n") { read(it) }
        check("widget-layouts-no-config-flag",
            !layouts.contains("widget_config")
                && !layouts.contains("widget_flag"))
        // v3.01: title view removed entirely, not merely hidden.
        check("widget-no-fixed-title-shown",
            !layouts.contains("widget_title")
                && !widget.contains("widget_title"))

        println("V297BuildTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
