package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: unified2 compile-fail roots (678 errors, log a085cec9) stay fixed
 *  in the unified vc31800 tree; compilefix 24747240/a43948e0 delta
 *  reconciled here (batch7-11 kept in its correct fromXrayOutbound site). */
object CompileFixGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)
    private val K = "app/src/main/java/com/ali/icyng/"

    @JvmStatic fun main(a: Array<String?>?) {
        val xray = read(K + "XrayConfig.kt")
        check("xray-buildcustom-closed",
            xray.contains("fun canonicalCustomProtocol")
                && xray.contains("(om0)!!.put(\"protocol\", canonicalCustomProtocol((om0)"))
        check("sub-helpers",
            Subscription.importSubscriptionUrl(
                "https://panel.example.com/sub/t") ==
                "https://panel.example.com/sub/t"
                && Subscription.importSubscriptionHost(
                    "https://panel.example.com/sub/t") ==
                    "panel.example.com"
                && Subscription.selectedIdAfterImport("keep", "new") == "keep"
                && Subscription.normalizeUrlForDuplicate(
                    "HTTPS://Example.COM:443/sub/") ==
                    "https://example.com/sub"
                && Subscription.charsetFromContentType(
                    "text/plain; charset=bogus-xyz").name() == "UTF-8")
        check("prev-key", StoreData.PREV_KEY == "dataEncPrev")
        check("stale-consent-keys",
            StoreData.staleAllowInsecureKeys(
                listOf("allowInsecureProfile:gone",
                    "allowInsecureProfile:alive", "other"),
                listOf("alive")) ==
                listOf("allowInsecureProfile:gone"))
        val health = read(K + "Health.kt")
        check("health-framing-filter-in-exchange",
            health.contains("batch7-35: framing headers")
                && health.indexOf("batch7-35: framing headers")
                    < health.indexOf("startsWith(\"proxy-\")", health.indexOf("batch7-35: framing headers"))
                && health.contains("equals(\"upgrade\", true)"))
        val profile = read(K + "Profile.kt")
        check("profile-no-misplaced-snippets",
            profile.contains("batch7-11: TLS fields preserved")
                && profile.contains("batch12-9: UDP protocols"))
        println("CompileFixGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
