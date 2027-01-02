package com.ali.icyng

/**
 * Item 12 guard: the Aether command preview is explicitly a
 * placeholder, never a fake executable command. No
 * --bind 127.0.0.1:0, no fixed 10819, no fake entries value;
 * the real env keys and the Psiphon bind (when the shape needs
 * one) are shown as <...> placeholders resolved at start.
 */
object AetherPreviewPlaceholderGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        val off = AetherEditor.Fields()
        off.protocol = "masque"
        off.transport = "h3"
        off.psiphon = "off"
        val cmdOff = AetherEditor.previewCommand(off)!!
        check("preview-explicit-placeholder",
            cmdOff.contains("PLACEHOLDER preview") &&
                cmdOff.contains("NOT the executed command"))
        check("preview-no-zero-bind",
            !cmdOff.contains("127.0.0.1:0"))
        check("preview-no-fixed-10819",
            !cmdOff.contains("10819"))
        check("preview-random-bind-placeholder",
            cmdOff.contains(
                "--bind '127.0.0.1:<random-session-port>'"))
        check("preview-off-no-psiphon-bind",
            !cmdOff.contains("--psiphon-bind"))
        check("preview-env-keys",
            cmdOff.contains("PATH=/system/bin:/bin") &&
                cmdOff.contains("HOME='<data>/aether'") &&
                cmdOff.contains(
                    "AETHER_CONFIG='<data>/aether/config'") &&
                cmdOff.contains(
                    "LD_PRELOAD='<native>/libicybindshim.so'") &&
                cmdOff.contains("ICY_UNIX_DIR='<data>/aether/ux'") &&
                cmdOff.contains("cwd='<data>/aether'"))
        check("preview-native-placeholder-not-cwd-prefixed",
            cmdOff.contains("'<native>/libaether.so'") &&
                !cmdOff.contains("/<native>/") &&
                !cmdOff.contains("/<data>/"))

        val chain = AetherEditor.Fields()
        chain.protocol = "masque"
        chain.transport = "h3"
        chain.psiphon = "chain"
        chain.psiphonRegion = "DE"
        val cmdChain = AetherEditor.previewCommand(chain)!!
        check("preview-chain-psiphon-bind-placeholder",
            cmdChain.contains(
                "--psiphon-bind " +
                    "'127.0.0.1:<random-psiphon-session-port>'"))
        check("preview-entries-placeholder-path",
            cmdChain.contains(
                "--psiphon-server-entries " +
                    "'<data>/aether/psiphon/server-entries.txt'"))
        check("preview-entries-materialized-note",
            cmdChain.contains("materialized from the bundled asset") &&
                cmdChain.contains("hash-checked at start"))
        check("preview-no-fake-entries-value",
            !cmdChain.contains("shipped-list"))
        println("AetherPreviewPlaceholderGuardTest " +
            "passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
