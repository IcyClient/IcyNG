package com.ali.icyng

open class V251Test {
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
            // Direct-fetch registry: cancel runs every action once.
            var hit: BooleanArray? = booleanArrayOf(false, false)
            var r1: Runnable? = Health.registerDirectFetch(object : Runnable { override fun run() { (run { (hit)!![0] = true; (hit)!![0] }) } })
            var r2: Runnable? = Health.registerDirectFetch(object : Runnable { override fun run() { (run { (hit)!![1] = true; (hit)!![1] }) } })
            check("direct-registered", (Health.directFetchCountForTest() >= 2))
            Health.unregisterDirectFetch(r2)
            var n: Int = Health.cancelDirectFetches()
            check("direct-cancel-ran", (((hit)!![0] && !((hit)!![1])) && (n >= 1)))
            check("direct-registry-empty", (Health.directFetchCountForTest() == 0))
            check("direct-cancel-empty", (Health.cancelDirectFetches() == 0))
            // Trial order: cached first, all candidates kept, dedup.
            var order: Array<String?>? = Health.trialOrderWithCachedFirst("DE", arrayOf("US", "DE", "NL"))
            check("trial-cached-first", (((((order)!!.size == 3) && ((order)!![0])!!.equals("DE")) && ((order)!![1])!!.equals("US")) && ((order)!![2])!!.equals("NL")))
            var order2: Array<String?>? = Health.trialOrderWithCachedFirst("", arrayOf("US", "NL"))
            check("trial-no-cache", (((order2)!!.size == 2) && ((order2)!![0])!!.equals("US")))
            var order3: Array<String?>? = Health.trialOrderWithCachedFirst("XX", null)
            check("trial-null-candidates", (((order3)!!.size == 1) && ((order3)!![0])!!.equals("XX")))
            // Slow-drip SOCKS handshake: server drips one greeting
            // byte every 400ms; per-read SoTimeout (700ms) alone
            // would let the handshake run for many seconds. The
            // wall-clock deadline must cut it near 700ms.
            var server: java.net.ServerSocket? = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))
            var drip: Thread? = Thread({ run __lam2@{
                val c: java.net.Socket? = (server)!!.accept()
                try {
                    var __ex3: Throwable? = null
                    try {
                        var `in`: java.io.InputStream? = (c)!!.getInputStream()
                        (`in`)!!.read(ByteArray(64))
                        var `out`: java.io.OutputStream? = (c)!!.getOutputStream()
                        var i____loop4: Int = 0
                        __loop4@ while ((i____loop4 < 20)) {
                            (`out`)!!.write(5)
                            (`out`)!!.flush()
                            Thread.sleep((400).toLong())
                            i____loop4++
                        }
                    } catch (__t: Throwable) { __ex3 = __t; throw __t } finally {
                        try { c?.close() } catch (__ce: Throwable) { if (__ex3 == null) throw __ce else __ex3!!.addSuppressed(__ce) }
                    }
                } catch (ignored: Exception) {
                }
            } })
            (drip)!!.setDaemon(true)
            (drip)!!.start()
            var t0: Long = System.currentTimeMillis()
            var threw: Boolean = false
            try {
                (Health.socksConnect((server)!!.getLocalPort(), "", "", "example.com", 443, 700))!!.close()
            } catch (e: Exception) {
                threw = true
            }
            var elapsed: Long = (System.currentTimeMillis() - t0)
            (server)!!.close()
            check("slowdrip-handshake-throws", threw)
            check("slowdrip-handshake-deadline", (elapsed < (2500).toLong()))
            // Source wiring checks.
            var svc: String? = read("IcyVpnService.kt")
            check("gate-cancels-direct", (svc)!!.contains("Health.cancelDirectFetches()"))
            check("country-no-ping-trial", (!((svc)!!.contains("bestCountryKey")) && !((svc)!!.contains("trialOrderWithCachedFirst"))))
            check("country-no-blind-cache", !((svc)!!.contains("pings.put(cachedCc, 1L)")))
            var upd: String? = read("Updater.kt")
            check("updater-registers-direct", (upd)!!.contains("registerDirectFetch"))
            var sub: String? = read("SubscriptionFetcher.kt")
            check("subfetch-registers-direct", (sub)!!.contains("registerDirectFetch"))
            var main: String? = read("MainActivity.kt")
            check("warp-cancel-wired", ((main)!!.contains("WarpReg.cancel(warpGen)") && (main)!!.contains("WarpReg.isCancelled(warpGen)")))
            check("warp-no-retry-after-cancel", (main)!!.contains("while ((((attempt____loop230 < 4) && !(ok)) && !(AetherEngine.WarpReg.isCancelled(warpGen))))"))
            var health: String? = read("Health.kt")
            check("handshake-deadline-thread", (health)!!.contains("socks-handshake-deadline"))
            // '@' in URI path parses (audit v2.51).
            var atPath: Profile? = Profile.parse(("vless://11111111-2222-3333-4444-555555555555" + "@example.com:443?type=ws&path=/ws@x#n"))
            check("at-in-path", (((atPath != null) && "example.com".equals((atPath)!!.address)) && ((atPath)!!.port == 443)))
            var atPath2: Profile? = Profile.parse(("vless://11111111-2222-3333-4444-555555555555" + "@example.com:443/ws@path?type=ws#n"))
            check("at-in-raw-path", ((atPath2 != null) && "example.com".equals((atPath2)!!.address)))
            // Mixed WG conf + share link: both imported.
            var wg: String? = ((((((("[Interface]\nPrivateKey = " + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n") + "Address = 10.0.0.2/32\n[Peer]\nPublicKey = ") + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n") + "Endpoint = example.com:51820\n") + "AllowedIPs = 0.0.0.0/0\n") + "vless://11111111-2222-3333-4444-555555555555") + "@example.org:443?security=tls#mixed")
            var mixed: Profile.ImportResult? = Profile.parseImportResult(wg)
            check("mixed-wg-plus-link", (((mixed)!!.profiles)!!.size >= 2))
            // validateEdit catches bad port/interval.
            var bad: Subscription? = Subscription()
            (bad)!!.url = "https://example.com/sub"
            (bad)!!.overridePort = 99999
            check("validate-bad-port", !(((bad)!!.validateEdit())!!.isEmpty()))
            var bad2: Subscription? = Subscription()
            (bad2)!!.url = "https://example.com/sub"
            (bad2)!!.userIntervalHours = (0).toLong()
            check("validate-bad-interval", !(((bad2)!!.validateEdit())!!.isEmpty()))
            var main2: String? = read("MainActivity.kt")
            check("tab-clamp-6", (main2)!!.contains("Math.min(5,"))
            check("dead-entry-proxy-removed", !((main2)!!.contains("Entry proxy config id")))
            check("collapsed-not-counted", (main2)!!.contains("if (isCollapsed) {\n                    break@__loop126"))
            check("validate-edit-called", (main2)!!.contains("(probe)!!.validateEdit()"))
            (System.out)!!.println((((("V251Test " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
