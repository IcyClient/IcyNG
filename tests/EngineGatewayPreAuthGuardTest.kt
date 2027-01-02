package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: pre-auth permit wait is bounded, not instant reject,
 *  and the gateway guard test records greeting read success. */
object EngineGatewayPreAuthGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        val gw = String(Files.readAllBytes(Paths.get(
            "app/src/main/java/com/ali/icyng/EngineSocksGateway.kt")),
            Charsets.UTF_8)
        check("preauth-bounded-wait",
            gw.contains("preAuth.tryAcquire(") &&
                gw.contains("TimeUnit.MILLISECONDS") &&
                !gw.contains("if (!preAuth.tryAcquire()) return"))
        check("preauth-cap-kept", gw.contains("Semaphore(32)"))
        val test = String(Files.readAllBytes(Paths.get(
            "tests/EngineSocksGatewayGuardTest.kt")), Charsets.UTF_8)
        check("greeting-read-checked",
            test.contains("auth-method-read") &&
                test.contains("greetingRead"))
        println("EngineGatewayPreAuthGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
