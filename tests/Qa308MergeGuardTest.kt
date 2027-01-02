package com.ali.icyng
import java.io.File
/** qa308-merge: three-way merge guard (gateway wiring, UDP, SNI). */
object Qa308MergeGuardTest {
    private var passed = 0; private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") } else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        val gw = File("app/src/main/java/com/ali/icyng/EngineSocksGateway.kt").readText()
        check("qa308-merge gateway udp associate", gw.contains("cmd != 1 && cmd != 3") && gw.contains("DatagramSocket"))
        check("qa308-merge gateway idempotent start", gw.contains("server?.let{return it.localPort}"))
        val vpn = File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
        check("qa308-merge gateway wired", vpn.contains("engineGateway = gw") && vpn.contains("engineGateway?.stop()"))
        val xc = File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check("qa308-merge sni fallback", xc.contains("fun sniHostFallback") && xc.contains("engineSocksPort"))
        println("Qa308MergeGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
