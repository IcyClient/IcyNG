package com.ali.icyng
object CoreApi3GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(!src.contains("\"nonIPQuery\":\"skip\"") && !src.contains("put(\"nonIPQuery\""))
        check(src.contains("\\\"action\\\":\\\"hijack\\\",\\\"qType\\\":\\\"1,28\\\""))
        // qType is a core PortList: number or "1,28" string only;
        // a JSON array [1,28] fails core config parse for every config.
        check(!src.contains("\\\"qType\\\":[") && !src.contains("put(\"qType\", java.util.Arrays.asList") && !src.contains("put(\"qType\", qTypes)"))
        check(src.contains("normalizeLegacyFreedomDnsCustom") && src.contains("legacyDnsRules"))
        check(src.contains("custom config dns legacy nonIPQuery/blockTypes cannot be mixed with rules"))
        check(src.contains("custom config reality ") && src.contains("serverNames"))
        check(src.contains("google-drive") && src.contains("ipsBlocked"))
        println("CoreApi3GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi3GuardTest failed") }
}
