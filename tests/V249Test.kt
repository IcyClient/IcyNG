package com.ali.icyng

open class V249Test {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(n: String?, c: Boolean) {
            if (c) {
                passed++
                (System.out)!!.println(("PASS " + n))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + n))
            }
        }
        internal @JvmStatic fun read(name: String?): String? {
            __loop1@ for (base in arrayOf(".", "source", (java.lang.String.valueOf(System.getProperty("user.home")) + "/workspace/projects/icyng/source"))) {
                var f: java.io.File? = java.io.File(((base + "/app/src/main/java/com/ali/icyng/") + name))
                if ((f)!!.exists()) {
                    return String((java.nio.file.Files.readAllBytes((f)!!.toPath()))!!, charset("UTF-8"))
                }
            }
            return ""
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Random session ports: high, free, distinct, avoid-listed.
            var avoid: MutableSet<Int?>? = java.util.HashSet<Int?>()
            var p1: Int = AetherEngine.allocateSessionPort(avoid)
            (avoid)!!.add(p1)
            var p2: Int = AetherEngine.allocateSessionPort(avoid)
            check("session-port-high", ((p1 >= 32768) && (p1 <= 60999)))
            check("session-port-distinct", ((p2 >= 32768) && (p2 != p1)))
            check("session-port-not-fixed", ((((p1 != 1819) && (p1 != 1821)) && (p1 != 1820)) && (p1 != 10808)))
            check("session-port-free", AetherEngine.portFree(p1))
            // buildArgs carries the session binds.
            var ae: Profile? = Profile.parse("aether://x#t")
            var args: String? = java.lang.String.join(" ", AetherEngine.buildArgs(ae, "/n", "/s", 45678, 45679))
            check("args-bind-session", (args)!!.contains("--bind 127.0.0.1:45678"))
            check("args-psiphon-bind-session", (args)!!.contains("--psiphon-bind 127.0.0.1:45679"))
            var defArgs: String? = java.lang.String.join(" ", AetherEngine.buildArgs(ae, "/n", "/s"))
            check("args-bind-default", ((defArgs)!!.contains("--bind 127.0.0.1:1819") && (defArgs)!!.contains("--psiphon-bind 127.0.0.1:1821")))
            // No java.net.Proxy SOCKS anywhere (local DNS leak).
            __loop2@ for (f in arrayOf("Health.kt", "AetherEngine.kt", "Updater.kt", "GeoUpdate.kt", "SubscriptionFetcher.kt", "MainActivity.kt")) {
                check(("no-proxy-socks-" + f), !((read(f))!!.contains("Proxy.Type.SOCKS")))
            }
            // SOCKS handshake is domain-form with auth (in-memory;
            // this VM blocks direct TCP for the JVM, so no listener).
            run {
                var clientOut: java.io.PipedOutputStream? = java.io.PipedOutputStream()
                var serverIn: java.io.PipedInputStream? = java.io.PipedInputStream(clientOut)
                var serverOut: java.io.PipedOutputStream? = java.io.PipedOutputStream()
                var clientIn: java.io.PipedInputStream? = java.io.PipedInputStream(serverOut)
                val seen: Array<String?>? = arrayOf("", "", "")
                var server: Thread? = Thread({ run __lam3@{
                    try {
                        var ver: Int = (serverIn)!!.read()
                        var n: Int = (serverIn)!!.read()
                        var method: Int = -(1)
                        var i____loop4: Int = 0
                        __loop4@ while ((i____loop4 < n)) {
                            method = (serverIn)!!.read()
                            i____loop4++
                        }
                        (seen)!![0] = ((java.lang.String.valueOf(ver) + "/") + method)
                        (serverOut)!!.write(byteArrayOf((5).toByte(), (2).toByte()))
                        (serverOut)!!.flush()
                        (serverIn)!!.read()
                        var ul: Int = (serverIn)!!.read()
                        var ub: ByteArray? = ByteArray(ul)
                        var off: Int = 0
                        __loop5@ while ((off < ul)) {
                            off = (off + (serverIn)!!.read(ub, off, (ul - off)))
                        }
                        (seen)!![1] = String((ub)!!, charset("UTF-8"))
                        var pl: Int = (serverIn)!!.read()
                        var i____loop6: Int = 0
                        __loop6@ while ((i____loop6 < pl)) {
                            (serverIn)!!.read()
                            i____loop6++
                        }
                        (serverOut)!!.write(byteArrayOf((1).toByte(), (0).toByte()))
                        (serverOut)!!.flush()
                        (serverIn)!!.read()
                        (serverIn)!!.read()
                        (serverIn)!!.read()
                        var atyp: Int = (serverIn)!!.read()
                        var hl: Int = (serverIn)!!.read()
                        var hb: ByteArray? = ByteArray(hl)
                        off = 0
                        __loop7@ while ((off < hl)) {
                            off = (off + (serverIn)!!.read(hb, off, (hl - off)))
                        }
                        (seen)!![2] = ((java.lang.String.valueOf(atyp) + ":") + String((hb)!!, charset("UTF-8")))
                        (serverIn)!!.read()
                        (serverIn)!!.read()
                        (serverOut)!!.write(byteArrayOf((5).toByte(), (0).toByte(), (0).toByte(), (1).toByte(), (127).toByte(), (0).toByte(), (0).toByte(), (1).toByte(), (0).toByte(), (0).toByte()))
                        (serverOut)!!.flush()
                    } catch (ignored: Exception) {
                    }
                } })
                (server)!!.setDaemon(true)
                (server)!!.start()
                Health.socksHandshake(clientIn, clientOut, "icyng", "secretpair", "example.invalid", 8080)
                (server)!!.join(5000)
                check("socks-greeting-auth", "5/2".equals((seen)!![0]))
                check("socks-auth-user", "icyng".equals((seen)!![1]))
                check("socks-domain-atyp", "3:example.invalid".equals((seen)!![2]))
            }
            // HTTP exchange: chunked body, header injection blocked.
            run {
                var response: String? = ((("HTTP/1.1 200 OK\r\n" + "Content-Type: text/plain\r\n") + "Transfer-Encoding: chunked\r\n\r\n") + "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
                var reqOut: java.io.ByteArrayOutputStream? = java.io.ByteArrayOutputStream()
                var headers: MutableMap<String?, String?>? = java.util.LinkedHashMap<String?, String?>()
                (headers)!!.put("User-Agent", "IcyNG-Test")
                (headers)!!.put("X-Bad", "a\r\nInjected: 1")
                val body: java.io.ByteArrayOutputStream? = java.io.ByteArrayOutputStream()
                var r: Health.SocksHttpResponse? = Health.exchangeHttp(java.io.ByteArrayInputStream((response)!!.toByteArray(charset("UTF-8"))), reqOut, "example.invalid", 8080, "/path?q=1", headers, object : Health.SocksBodySink { override fun write(buf: ByteArray?, off: Int, len: Int): Boolean { return run __lam8@{
                    (body)!!.write((buf)!!, off, len)
                    return@__lam8 true
                } } })
                check("fetch-status", ((r)!!.status == 200))
                check("fetch-chunked-body", "hello world".equals((body)!!.toString("UTF-8")))
                var req: String? = (reqOut)!!.toString("UTF-8")
                check("fetch-header-injection-blocked", !((req)!!.contains("Injected")))
                check("fetch-host-header", (req)!!.contains("Host: example.invalid:8080"))
                check("fetch-identity-encoding", (req)!!.contains("Accept-Encoding: identity"))
            }
            // Streaming content-length body (download path).
            run {
                var payload: ByteArray? = ByteArray(100000)
                java.util.Arrays.fill(payload, ('x').toByte())
                var resp: java.io.ByteArrayOutputStream? = java.io.ByteArrayOutputStream()
                (resp)!!.write((((("HTTP/1.1 200 OK\r\n" + "Content-Length: 100000\r\n\r\n")))!!.toByteArray(charset("UTF-8")))!!)
                (resp)!!.write((payload)!!)
                val streamed: LongArray? = longArrayOf((0).toLong())
                var r2: Health.SocksHttpResponse? = Health.exchangeHttp(java.io.ByteArrayInputStream((resp)!!.toByteArray()), java.io.ByteArrayOutputStream(), "example.invalid", 0, "/big", null, object : Health.SocksBodySink { override fun write(buf: ByteArray?, off: Int, len: Int): Boolean { return run __lam9@{
                    (streamed)!![0] = ((streamed)!![0] + len)
                    return@__lam9 true
                } } })
                check("stream-status", ((r2)!!.status == 200))
                check("stream-bytes", ((streamed)!![0] == (100000).toLong()))
            }
            // Updater redirect allowlist still enforced.
            var rejected: Boolean = false
            try {
                Updater.githubRedirect("https://evil.example.com/x", 200, null)
            } catch (e: Exception) {
                rejected = true
            }
            check("updater-allowlist", rejected)
            check("updater-redirect-ok", "https://objects.githubusercontent.com/a".equals(Updater.githubRedirect("https://github.com/a", 302, "https://objects.githubusercontent.com/a")))
            (System.out)!!.println((((("V249: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
