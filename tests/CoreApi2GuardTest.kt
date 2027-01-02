package com.ali.icyng
object CoreApi2GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(src.contains("wsPathWithEarlyData") && src.contains("?ed="))
        check(!src.contains("\"maxEarlyData\":") && !src.contains("\"earlyDataHeaderName\":"))
        check(src.contains("vmess alterId unsupported by current Xray"))
        check(src.contains("shadowsocks udp-over-tcp unsupported by current Xray"))
        check(src.contains("\\\"type\\\":\\\"udphop\\\"") && src.contains("\\\"remotePorts\\\""))
        check(!src.contains("\\\"udpHop\\\":{\\\"ports\\\""))
        check(src.contains("normalizeRemovedCustomCoreConfig"))
        check(src.contains("custom config transport removed in current Xray"))
        check(src.contains("custom config legacy XTLS removed in current Xray"))
        check(src.contains("custom config global transport removed in current Xray"))
        check(src.contains("\\\"domainStrategy\\\":") && !src.contains("\\\"targetStrategy\\\":"))
        println("CoreApi2GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi2GuardTest failed") }
}
