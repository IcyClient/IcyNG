package com.ali.icyng

import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: authenticated engine SOCKS gateway (v2.95) on vc30600.
 *  RFC 1929 auth mandatory, CONNECT+UDP relayed (vc308), BIND refused,
 *  fail-closed, ephemeral loopback port, stop closes listener;
 *  main+chain hops dial gateway+creds, override without creds
 *  fails closed; service lifecycle stops on every path. */
object EngineSocksGatewayTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    private fun readN(inp: InputStream, n: Int): ByteArray {
        val b = ByteArray(n); var off = 0
        while (off < n) {
            val r = inp.read(b, off, n - off)
            if (r < 0) throw AssertionError("eof at $off/$n")
            off += r
        }
        return b
    }

    /** Fake unauthenticated engine SOCKS: CONNECT -> success + echo. */
    private fun fakeEngine(): ServerSocket {
        val srv = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val t = Thread {
            while (!srv.isClosed) {
                val c = try { srv.accept() } catch (e: Exception) { return@Thread }
                Thread {
                    try {
                        c.soTimeout = 5000
                        val i = c.getInputStream(); val o = c.getOutputStream()
                        val g = readN(i, 2); readN(i, g[1].toInt() and 0xff)
                        o.write(byteArrayOf(5, 0)); o.flush()
                        val h = readN(i, 4)
                        when (h[3].toInt() and 0xff) {
                            1 -> readN(i, 6)
                            3 -> readN(i, (readN(i, 1)[0].toInt() and 0xff) + 2)
                            4 -> readN(i, 18)
                        }
                        if ((h[1].toInt() and 0xff) == 3) {
                            // UDP ASSOCIATE: echo datagrams back.
                            val udp = DatagramSocket(0,
                                InetAddress.getByName("127.0.0.1"))
                            val up = udp.localPort
                            o.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1,
                                (up shr 8).toByte(), up.toByte())); o.flush()
                            Thread {
                                try {
                                    val b = ByteArray(2048)
                                    while (!udp.isClosed) {
                                        val pkt = DatagramPacket(b, b.size)
                                        udp.receive(pkt)
                                        udp.send(DatagramPacket(
                                            pkt.data, pkt.offset,
                                            pkt.length,
                                            pkt.socketAddress))
                                    }
                                } catch (ignored: Exception) {
                                } finally {
                                    try { udp.close() }
                                    catch (ignored: Exception) {}
                                }
                            }.apply { isDaemon = true }.start()
                        } else {
                            o.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 0)); o.flush()
                        }
                        val buf = ByteArray(1024)
                        while (true) {
                            val n = i.read(buf); if (n < 0) break
                            o.write(buf, 0, n); o.flush()
                        }
                    } catch (ignored: Exception) {
                    } finally { try { c.close() } catch (ignored: Exception) {} }
                }.apply { isDaemon = true }.start()
            }
        }
        t.isDaemon = true; t.start()
        return srv
    }

    private fun connect(port: Int): Socket {
        val s = Socket("127.0.0.1", port); s.soTimeout = 5000; return s
    }

    /** Greeting+auth; returns auth status byte, or -1 if no-auth rejected. */
    private fun auth(s: Socket, user: String, pass: String): Int {
        val o = s.getOutputStream(); val i = s.getInputStream()
        o.write(byteArrayOf(5, 1, 2)); o.flush()
        val g = readN(i, 2)
        if ((g[1].toInt() and 0xff) != 2) return -1
        val u = user.toByteArray(Charsets.UTF_8)
        val p = pass.toByteArray(Charsets.UTF_8)
        o.write(byteArrayOf(1, u.size.toByte())); o.write(u)
        o.write(byteArrayOf(p.size.toByte())); o.write(p); o.flush()
        return readN(i, 2)[1].toInt() and 0xff
    }

    @JvmStatic fun main(a: Array<String?>?) {
        // Fail-closed construction: bad port / empty creds rejected.
        var threw = 0
        try { EngineSocksGateway(0, "icyng", "x").start() }
        catch (e: IllegalArgumentException) { threw++ }
        try { EngineSocksGateway(1080, "", "x").start() }
        catch (e: IllegalArgumentException) { threw++ }
        try { EngineSocksGateway(1080, "icyng", "").start() }
        catch (e: IllegalArgumentException) { threw++ }
        check("gateway-invalid-args-fail-closed", threw == 3)

        val engine = fakeEngine()
        val gw = EngineSocksGateway(engine.localPort, "icyng", "session-secret")
        gw.start()
        try {
            check("gateway-ephemeral-loopback", gw.port > 0 && gw.port != engine.localPort)
            connect(gw.port).use { s ->
                val o = s.getOutputStream()
                o.write(byteArrayOf(5, 1, 0)); o.flush()
                val g = readN(s.getInputStream(), 2)
                check("gateway-noauth-rejected", (g[1].toInt() and 0xff) == 0xff)
            }
            connect(gw.port).use { s ->
                check("gateway-wrong-pass-rejected", auth(s, "icyng", "wrong") != 0)
            }
            connect(gw.port).use { s ->
                check("gateway-wrong-user-rejected", auth(s, "other", "session-secret") != 0)
            }
            for (cmd in intArrayOf(2)) {
                connect(gw.port).use { s ->
                    check("gateway-auth-ok-$cmd", auth(s, "icyng", "session-secret") == 0)
                    val o = s.getOutputStream()
                    o.write(byteArrayOf(5, cmd.toByte(), 0, 1, 127, 0, 0, 1, 0, 80))
                    o.flush()
                    val r = readN(s.getInputStream(), 10)
                    check("gateway-cmd$cmd-refused", (r[1].toInt() and 0xff) == 0x07)
                }
            }
            connect(gw.port).use { s ->
                check("gateway-auth-ok", auth(s, "icyng", "session-secret") == 0)
                val o: OutputStream = s.getOutputStream()
                o.write(byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1, 0, 80)); o.flush()
                val r = readN(s.getInputStream(), 10)
                check("gateway-connect-ok", (r[1].toInt() and 0xff) == 0)
                o.write("ping-through-gateway".toByteArray(Charsets.UTF_8)); o.flush()
                val echo = readN(s.getInputStream(), 20)
                check("gateway-forward-echo",
                    String(echo, Charsets.UTF_8) == "ping-through-gateway")
            }
            // UDP ASSOCIATE requires auth too: no-auth greeting
            // and wrong credentials never reach ASSOCIATE.
            connect(gw.port).use { s ->
                val o = s.getOutputStream()
                o.write(byteArrayOf(5, 1, 0)); o.flush()
                val g = readN(s.getInputStream(), 2)
                check("gateway-udp-noauth-rejected",
                    (g[1].toInt() and 0xff) == 0xff)
            }
            connect(gw.port).use { s ->
                check("gateway-udp-wrong-pass-rejected",
                    auth(s, "icyng", "wrong") != 0)
            }
            // Authenticated UDP ASSOCIATE relays datagrams; a
            // foreign source datagram after pinning is dropped.
            connect(gw.port).use { s ->
                check("gateway-udp-auth-ok",
                    auth(s, "icyng", "session-secret") == 0)
                val o = s.getOutputStream()
                o.write(byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0))
                o.flush()
                val r = readN(s.getInputStream(), 10)
                check("gateway-udp-associate-ok",
                    (r[1].toInt() and 0xff) == 0)
                val relayPort = ((r[8].toInt() and 0xff) shl 8) or
                    (r[9].toInt() and 0xff)
                val udp = DatagramSocket(0,
                    InetAddress.getByName("127.0.0.1"))
                udp.soTimeout = 3000
                val payload = byteArrayOf(0, 0, 0, 1, 127, 0, 0, 1,
                    0, 80) + "udp-through-gateway"
                    .toByteArray(Charsets.UTF_8)
                udp.send(DatagramPacket(payload, payload.size,
                    InetAddress.getByName("127.0.0.1"), relayPort))
                val buf = ByteArray(2048)
                val pkt = DatagramPacket(buf, buf.size)
                udp.receive(pkt)
                check("gateway-udp-relay-echo",
                    String(pkt.data, pkt.offset, pkt.length,
                        Charsets.UTF_8).contains("udp-through-gateway"))
                // Foreign source (different socket/port) after
                // pinning: dropped, no echo back to it.
                val foreign = DatagramSocket(0,
                    InetAddress.getByName("127.0.0.1"))
                foreign.soTimeout = 700
                foreign.send(DatagramPacket(payload, payload.size,
                    InetAddress.getByName("127.0.0.1"), relayPort))
                var foreignEcho = true
                try {
                    val fb = ByteArray(2048)
                    foreign.receive(DatagramPacket(fb, fb.size))
                } catch (e: Exception) { foreignEcho = false }
                check("gateway-udp-foreign-dropped", !foreignEcho)
                foreign.close(); udp.close()
            }
        } finally {
            val port = gw.port
            gw.stop()
            check("gateway-stop-port-cleared", gw.port == -1)
            var refused = false
            val settleDeadline = System.currentTimeMillis() + 2000
            while (!refused && System.currentTimeMillis() < settleDeadline) {
                try { connect(port).close(); Thread.sleep(50) }
                catch (e: Exception) { refused = true }
            }
            check("gateway-stop-closes-listener", refused)
            engine.close()
        }

        // XrayConfig override: main hop + chain hop dial gateway+creds.
        val o = XrayConfig.Options()
        o.loopbackUser = "icyng"; o.loopbackPass = "session-secret"
        o.engineSocksUser = "icyng"; o.engineSocksPass = "session-secret"
        o.engineSocksPort = 23456
        val hop = XrayConfig.buildSocksHop(o.engineSocksPort, o)!!
        check("main-hop-gateway-creds", hop.contains("\"port\":23456")
            && hop.contains("session-secret"))
        val main = Profile.parse(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443" +
                "?security=tls&sni=example.com#main")
        val chain = Profile(); chain.protocol = "aether"; chain.name = "psi"
        chain.params!!["psiphon"] = "only"
        o.chainProfile = chain
        val built = XrayConfig.build(main, o)!!
        check("chain-hop-gateway-override", built.contains("\"port\":23456")
            && built.contains("\"user\":\"icyng\"")
            && built.contains("session-secret"))
        val bad = XrayConfig.Options()
        bad.chainProfile = chain; bad.engineSocksPort = 23456
        var threw2 = false
        try { XrayConfig.build(main, bad) }
        catch (e: IllegalArgumentException) { threw2 = true }
        check("chain-override-no-creds-fail-closed", threw2)

        // Service wiring source checks.
        val svc = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        val xray = read("app/src/main/java/com/ali/icyng/XrayConfig.kt")
        check("gateway-lifecycle-stops",
            svc.contains("private fun stopEngineGateway()")
            && svc.split("stopEngineGateway()").size >= 4)
        // vc32900: Tor gateway precedes Aether probe log;
        // Aether gateway still starts after its probe-ok.
        check("gateway-started-after-probe",
            svc.indexOf("log_stage_probe_ok") in 0 until
                svc.lastIndexOf("EngineSocksGateway((aetherEngine)!!.socketPathForPort(enginePort)"))
        check("main-hop-dials-gateway",
            svc.contains("buildSocksHop((o)!!.engineSocksPort, o, engineProfile, exitProfile)"))
        check("engine-socks-port-option",
            xray.contains("var engineSocksPort: Int = 0")
            && xray.contains("(c)!!.engineSocksPort = (o)!!.engineSocksPort"))

        println("EngineSocksGatewayTest: $passed PASS / $failed FAIL")
        if (failed > 0) throw AssertionError("$failed failed")
    }
}
