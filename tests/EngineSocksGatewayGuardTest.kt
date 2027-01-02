package com.ali.icyng

import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

/** EngineSocksGateway: auth required, loopback only,
 *  CONNECT forwarded to upstream engine SOCKS. */
object EngineSocksGatewayGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        check("constant-time-equal",
            EngineSocksGateway.constantTimeEquals(
                "abc".toByteArray(), "abc".toByteArray()))
        check("constant-time-unequal",
            !EngineSocksGateway.constantTimeEquals(
                "abc".toByteArray(), "abd".toByteArray()))
        check("read-fully-short",
            !EngineSocksGateway.readFully(
                ByteArrayInputStream(byteArrayOf(1)), ByteArray(2)))
        // Fake upstream SOCKS + echo target.
        val echo = ServerSocket(0)
        thread(isDaemon = true) {
            while (true) {
                val c = try { echo.accept() } catch (e: IOException) { break }
                thread(isDaemon = true) {
                    try {
                        val buf = ByteArray(64)
                        val n = c.getInputStream().read(buf)
                        if (n > 0) {
                            c.getOutputStream().write(buf, 0, n)
                            c.getOutputStream().flush()
                        }
                    } catch (ignored: IOException) { }
                }
            }
        }
        val upstream = ServerSocket(0)
        thread(isDaemon = true) {
          while (true) {
            val c = try { upstream.accept() } catch (e: IOException) { break }
            thread(isDaemon = true) { try {
            val i = c.getInputStream(); val o = c.getOutputStream()
            val g = ByteArray(3); EngineSocksGateway.readFully(i, g)
            o.write(byteArrayOf(5, 0)); o.flush()
            val h = ByteArray(10); EngineSocksGateway.readFully(i, h)
            val port = ((h[8].toInt() and 0xFF) shl 8) or
                (h[9].toInt() and 0xFF)
            val target = Socket("127.0.0.1", port)
            o.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 0))
            o.flush()
            thread(isDaemon = true) {
                target.getInputStream().copyTo(o)
            }
            i.copyTo(target.getOutputStream())
            } catch (ignored: IOException) { } }
          }
        }
        val gw = EngineSocksGateway(upstream.localPort,
            "user1", "pass1")
        val port = gw.start()
        try {
            // Wrong password is rejected. vc319: on a loaded
            // machine the loopback connection can be reset/EOF
            // before the auth-method reply (Ali android vc31800
            // evidence: FAIL auth-method + Connection reset,
            // reproducible there, green here); retry the whole
            // scenario on transport failure only. The checks
            // themselves are unchanged and run exactly once on
            // the successful attempt; if every attempt fails at
            // transport level both checks fail.
            var wrongDone = false
            for (attempt in 1..5) {
                try {
                    Socket("127.0.0.1", port).use { s ->
                        s.soTimeout = 10000
                        val o = s.getOutputStream(); val i = s.getInputStream()
                        o.write(byteArrayOf(5, 1, 2)); o.flush()
                        val r = ByteArray(2)
                        val greetingRead =
                            EngineSocksGateway.readFully(i, r)
                        if (!greetingRead) {
                            throw IOException("auth-method EOF")
                        }
                        check("auth-method-read", greetingRead)
                        check("auth-method-" + (r[0].toInt() and 0xff) +
                            "-" + (r[1].toInt() and 0xff),
                            greetingRead && r[0].toInt() == 5 &&
                                r[1].toInt() == 2)
                        val u = "user1".toByteArray()
                        val p = "wrong".toByteArray()
                        o.write(byteArrayOf(1, u.size.toByte()) + u +
                            byteArrayOf(p.size.toByte()) + p); o.flush()
                        val ar = ByteArray(2)
                        if (!EngineSocksGateway.readFully(i, ar)) {
                            throw IOException("auth-reply EOF")
                        }
                        check("wrong-password-rejected", ar[1].toInt() != 0)
                    }
                    wrongDone = true
                    break
                } catch (e: IOException) {
                    if (attempt == 5) throw e
                    Thread.sleep(200)
                }
            }
            if (!wrongDone) {
                check("auth-method-read", false)
                check("auth-method-0-0", false)
                check("wrong-password-rejected", false)
            }
            // Right credentials relay bytes end to end.
            Socket("127.0.0.1", port).use { s ->
                s.soTimeout = 10000
                val o = s.getOutputStream(); val i = s.getInputStream()
                o.write(byteArrayOf(5, 1, 2)); o.flush()
                val r = ByteArray(2)
                val greetingRead = EngineSocksGateway.readFully(i, r)
                check("auth-method-ok-read", greetingRead &&
                    r[0].toInt() == 5 && r[1].toInt() == 2)
                if (!greetingRead ||
                    r[0].toInt() != 5 || r[1].toInt() != 2) {
                    throw IOException("auth-method reply")
                }
                val u = "user1".toByteArray()
                val p = "pass1".toByteArray()
                o.write(byteArrayOf(1, u.size.toByte()) + u +
                    byteArrayOf(p.size.toByte()) + p); o.flush()
                val ar = ByteArray(2)
                EngineSocksGateway.readFully(i, ar)
                check("auth-ok", ar[1].toInt() == 0)
                val ep = echo.localPort
                o.write(byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1,
                    (ep shr 8).toByte(), ep.toByte())); o.flush()
                val rep = ByteArray(10)
                EngineSocksGateway.readFully(i, rep)
                check("connect-ok", rep[1].toInt() == 0)
                o.write("ping".toByteArray()); o.flush()
                val back = ByteArray(4)
                EngineSocksGateway.readFully(i, back)
                check("relay", String(back) == "ping")
            }
        } finally {
            gw.stop(); upstream.close(); echo.close()
        }
        println("EngineSocksGatewayGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
