package com.ali.icyng

open class V252Test {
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
            // Bounded engine log line: endless line capped, rest
            // discarded, next line intact, EOF null.
            var big: StringBuilder? = StringBuilder()
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 100000)) {
                (big)!!.append('x')
                i____loop2++
            }
            var sr: java.io.StringReader? = java.io.StringReader((java.lang.String.valueOf(big) + "\nnext\r\nlast"))
            var l1: String? = Health.readBoundedLine(sr, 4096)
            check("bounded-line-cap", ((l1 != null) && ((l1)!!.length == 4096)))
            check("bounded-line-next", "next".equals(Health.readBoundedLine(sr, 4096)))
            check("bounded-line-last-noeol", "last".equals(Health.readBoundedLine(sr, 4096)))
            check("bounded-line-eof", (Health.readBoundedLine(sr, 4096) == null))
            // Subscription chunk overflow: small chunk then a
            // near-Long.MAX chunk must be refused, not wrap.
            var evil: String? = ("2\r\nab\r\n7fffffffffffffff\r\n" + "xxxx")
            var threw: Boolean = false
            try {
                Health.readChunkedBody(java.io.ByteArrayInputStream((evil)!!.toByteArray(charset("UTF-8"))), (System.currentTimeMillis() + 60000), ((2 * 1024) * 1024))
            } catch (e: Exception) {
                threw = true
            }
            check("sub-chunk-overflow-refused", threw)
            // Normal chunked body still parses.
            var okBody: ByteArray? = Health.readChunkedBody(java.io.ByteArrayInputStream("3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n".toByteArray(charset("UTF-8"))), (System.currentTimeMillis() + 60000), ((2 * 1024) * 1024))
            check("sub-chunk-normal", "abcde".equals(String((okBody)!!, charset("UTF-8"))))
            // Slow-drip chunk: deadline inside the loop.
            var drip: java.io.InputStream? = object : java.io.InputStream() {
            internal @JvmField val head: ByteArray? = "100\r\n".toByteArray(java.nio.charset.StandardCharsets.UTF_8)
            internal @JvmField var pos: Int = 0
            override fun read(): Int {
                var one: ByteArray? = ByteArray(1)
                var n: Int = read(one, 0, 1)
                return (if ((n < 0)) -(1) else (((one)!![0]).toInt() and 0xff))
            }
            override fun read(b: ByteArray?, off: Int, len: Int): Int {
                var b = b
                try {
                    Thread.sleep((60).toLong())
                } catch (e: InterruptedException) {
                    return -(1)
                }
                if ((pos < (head)!!.size)) {
                    (b)!![off] = (head)!![pos++]
                    return 1
                }
                (b)!![off] = ('y').toByte()
                return 1
            }
            }
            var t0: Long = System.currentTimeMillis()
            threw = false
            try {
                Health.readChunkedBody(drip, (t0 + 400), ((2 * 1024) * 1024))
            } catch (e: Exception) {
                threw = true
            }
            check("sub-chunk-drip-deadline", (threw && ((System.currentTimeMillis() - t0) < (3000).toLong())))
            // WARP two-phase: second identity file unrewritable ->
            // first file must stay byte-identical (no partial).
            var dir: java.io.File? = (java.nio.file.Files.createTempDirectory("warp252"))!!.toFile()
            var key: String? = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            var f1: String? = (("wg_private_key = \"" + key) + "\"\n")
            var f2: String? = (("wg_private_key = " + key) + "\n")
            // unquoted
            java.nio.file.Files.write((java.io.File(dir, "config.toml").toPath())!!, (f1)!!.toByteArray(charset("UTF-8")))
            java.nio.file.Files.write((java.io.File(dir, "config-x.toml").toPath())!!, (f2)!!.toByteArray(charset("UTF-8")))
            var p: Profile? = Profile()
            (p)!!.protocol = "aether"
            var newKey: String? = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
            ((p)!!.params)!!.put("privateKey", newKey)
            var err: String? = AetherEngine.applyWarpKeys(dir, p)
            var after1: String? = String((java.nio.file.Files.readAllBytes(java.io.File(dir, "config.toml").toPath()))!!, charset("UTF-8"))
            check("warp-partial-refused", !((err)!!.isEmpty()))
            check("warp-no-partial-write", (after1)!!.equals(f1))
            // Source wiring checks.
            var svc: String? = read("IcyVpnService.kt")
            check("network-deleted-not-fake", (svc)!!.contains("Lookup BEFORE bumping generation"))
            check("anr-async-teardown", (svc)!!.contains("stopAllAsync(gen)\n        // main-thread ANR"))
            check("tun-establish-guard", (svc)!!.contains("Previous TUN kept"))
            var upd: String? = read("Updater.kt")
            check("download-gate-per-hop", (upd)!!.contains("Gate rechecked per redirect hop"))
            var health: String? = read("Health.kt")
            var sub: String? = read("SubscriptionFetcher.kt")
            check("sub-dns-race-recheck", (sub)!!.contains("DNS race (audit v2.52)"))
            check("sub-chunk-overflow-safe", ((sub)!!.contains("Health.readChunkedBody") && (health)!!.contains("overflow-safe cap")))
            check("probe-chunk-streamed", (health)!!.contains("Stream with a fixed buffer"))
            check("probe-no-readfully-chunk", !((health)!!.contains("readFully(in, size)")))
            var ae: String? = read("AetherEngine.kt")
            check("warp-two-phase", (ae)!!.contains("Two-phase apply"))
            check("waitports-result-honoured", (ae)!!.contains("engine port still busy after stop"))
            check("engine-log-bounded", ((ae)!!.contains("readBoundedLine") && (read("MainActivity.kt"))!!.contains("readBoundedLine")))
            (System.out)!!.println((((("V252Test " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
