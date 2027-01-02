package com.ali.icyng

import java.io.File
import java.nio.file.Files
import java.nio.file.Paths

/**
 * Keeper: the Aether/Psiphon and Hysteria v1 internal
 * listeners are closed -- Unix sockets via the bind shim,
 * per-session RFC 1929 credentials on Hysteria v1, gateway
 * as sole client, no unauthenticated loopback fallback.
 */
object BindShimGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(path: String): String =
        String(Files.readAllBytes(Paths.get(path)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val shim = read(
            "app/src/main/java/com/ali/icyng/BindShim.kt")
        val aether = read(
            "app/src/main/java/com/ali/icyng/AetherEngine.kt")
        val hy1 = read(
            "app/src/main/java/com/ali/icyng/Hysteria1Engine.kt")
        val gw = read(
            "app/src/main/java/com/ali/icyng/EngineSocksGateway.kt")
        val svc = read(
            "app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        val xray = read(
            "app/src/main/java/com/ali/icyng/XrayConfig.kt")
        val fetch = read("fetch-cores.sh")
        val gradle = read("app/build.gradle")
        val csrc = read("tools/native/icybindshim.c")

        check("shim-fail-closed-named",
            shim.contains("NR:bindshim-missing") &&
                shim.contains("LD_PRELOAD") &&
                shim.contains("ICY_UNIX_DIR"))
        check("aether-shim-env",
            aether.contains("BindShim.prepare(stateDir!!)") &&
                aether.contains("BindShim.applyEnv"))
        check("hy1-shim-env",
            hy1.contains("BindShim.prepare(state)") &&
                hy1.contains("BindShim.applyEnv"))
        check("service-no-tcp-gateway-upstream",
            !svc.contains("EngineSocksGateway(enginePort") &&
                svc.contains(
                    "EngineSocksGateway((aetherEngine)!!.socketPathForPort(enginePort)") &&
                // HY1 service branch is slice A; engine auth/unix
                // closure itself is guarded above/below.
                hy1.contains("socksSocketPath"))
        check("xray-no-raw-engine-dial",
            !xray.contains("AetherEngine.socksPortFor(chain)"))
        check("hy1-config-auth-mandatory",
            hy1.contains("hysteria1 socks credentials required") &&
                hy1.contains("\\\"user\\\": ") &&
                hy1.contains("\\\"password\\\": "))
        check("hy1-greeting-auth-only",
            hy1.contains("byteArrayOf(5, 1, 0x02)") &&
                !hy1.contains("socksGreetingOk(socksPort)"))
        check("aether-probe-unix-only",
            aether.contains("probeUrlOnceUnix(socketPathForPort(port)") &&
                aether.contains("UnixSocket.connect(path, sockTimeout)"))
        check("gateway-upstream-auth",
            gw.contains("upstreamUser") &&
                gw.contains("byteArrayOf(5, 1, 0x02)"))
        check("gateway-udp-unix-dgram",
            gw.contains("relayUdpUnix") &&
                gw.contains("UnixSocket.connectDgram") &&
                gw.contains("BindShim.udpSocketPath"))
        check("pins-fetch-gradle",
            fetch.contains("EXPECTED_BINDSHIM_SHA256") &&
                fetch.contains("libicybindshim.so") &&
                gradle.contains("libicybindshim.so"))
        check("shim-c-converts-bind-connect",
            csrc.contains("ICY_UNIX_DIR") &&
                csrc.contains("%s/%s-%d.sock") &&
                csrc.contains("AF_UNIX"))
        // BindShim path helpers are pure and exact.
        val dir = File("/tmp/icyng-test-state")
        check("shim-paths",
            BindShim.tcpSocketPath(BindShim.unixDir(dir), 18199) ==
                "/tmp/icyng-test-state/ux/tcp-18199.sock" &&
                BindShim.udpSocketPath(BindShim.unixDir(dir), 45079) ==
                "/tmp/icyng-test-state/ux/udp-45079.sock")
        check("shim-unavailable-without-lib",
            !BindShim.available(null) &&
                !BindShim.available("/nonexistent"))
        var threw = false
        try {
            BindShim.applyEnv(HashMap(), "/nonexistent", dir)
        } catch (e: IllegalStateException) {
            threw = (e.message ?: "").contains("NR:bindshim-missing")
        }
        check("shim-applyenv-fail-closed", threw)

        println("BindShimGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
