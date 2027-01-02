package com.ali.icyng

open class V248Test {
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
            // Direct-only stats read is real traffic, not empty.
            var directOnly: String? = "direct,uplink,100;direct,downlink,250"
            check("stats-direct-tag", (Health.statsHasDirectTag(directOnly) && !(Health.statsHasProxyTag(directOnly))))
            check("stats-no-direct", ((!(Health.statsHasDirectTag("proxy,uplink,5")) && !(Health.statsHasDirectTag(null))) && !(Health.statsHasDirectTag(""))))
            var d: LongArray? = XrayConfig.statsDeltaForTag(directOnly, "direct")
            check("stats-direct-delta", (((d)!![0] == (100).toLong()) && ((d)!![1] == (250).toLong())))
            // Slow-drip probe must hit the wall-clock deadline:
            // local HTTP server drips the status line 1 byte/250ms;
            // read-timeout alone (per-read) would take >4s.
            var http: java.net.ServerSocket? = java.net.ServerSocket(0)
            var httpPort: Int = (http)!!.getLocalPort()
            var drip: Thread? = Thread({ run __lam2@{
                val s: java.net.Socket? = (http)!!.accept()
                try {
                    var __ex3: Throwable? = null
                    try {
                        var buf: ByteArray? = ByteArray(4096)
                        ((s)!!.getInputStream())!!.read(buf)
                        var `out`: java.io.OutputStream? = (s)!!.getOutputStream()
                        __loop4@ for (b in "HTTP/1.1 204 No Content\r\n\r\n".toByteArray(charset("UTF-8"))) {
                            (`out`)!!.write((b).toInt())
                            (`out`)!!.flush()
                            Thread.sleep((250).toLong())
                        }
                    } catch (__t: Throwable) { __ex3 = __t; throw __t } finally {
                        try { s?.close() } catch (__ce: Throwable) { if (__ex3 == null) throw __ce else __ex3!!.addSuppressed(__ce) }
                    }
                } catch (ignored: Exception) {
                }
            } })
            (drip)!!.setDaemon(true)
            (drip)!!.start()
            // Minimal SOCKS5 no-auth relay to the drip server.
            var socks: java.net.ServerSocket? = java.net.ServerSocket(0)
            var socksPort: Int = (socks)!!.getLocalPort()
            var relay: Thread? = Thread({ run __lam5@{
                val c: java.net.Socket? = (socks)!!.accept()
                try {
                    var __ex6: Throwable? = null
                    try {
                        var `in`: java.io.InputStream? = (c)!!.getInputStream()
                        var `out`: java.io.OutputStream? = (c)!!.getOutputStream()
                        var ver: Int = (`in`)!!.read()
                        var n: Int = (`in`)!!.read()
                        var i____loop7: Int = 0
                        __loop7@ while ((i____loop7 < n)) {
                            (`in`)!!.read()
                            i____loop7++
                        }
                        (`out`)!!.write(byteArrayOf((5).toByte(), (0).toByte()))
                        (`out`)!!.flush()
                        (`in`)!!.read()
                        (`in`)!!.read()
                        (`in`)!!.read()
                        var atyp: Int = (`in`)!!.read()
                        if ((atyp == 3)) {
                            var l: Int = (`in`)!!.read()
                            var i____loop8: Int = 0
                            __loop8@ while ((i____loop8 < l)) {
                                (`in`)!!.read()
                                i____loop8++
                            }
                        } else if ((atyp == 1)) {
                            var i____loop9: Int = 0
                            __loop9@ while ((i____loop9 < 4)) {
                                (`in`)!!.read()
                                i____loop9++
                            }
                        }
                        (`in`)!!.read()
                        (`in`)!!.read()
                        var t: java.net.Socket? = java.net.Socket("127.0.0.1", httpPort)
                        (`out`)!!.write(byteArrayOf((5).toByte(), (0).toByte(), (0).toByte(), (1).toByte(), (127).toByte(), (0).toByte(), (0).toByte(), (1).toByte(), (0).toByte(), (0).toByte()))
                        (`out`)!!.flush()
                        var up: Thread? = Thread({ run __lam10@{
                            try {
                                (`in`)!!.transferTo((t)!!.getOutputStream())
                            } catch (ignored: Exception) {
                            }
                        } })
                        (up)!!.setDaemon(true)
                        (up)!!.start()
                        ((t)!!.getInputStream())!!.transferTo(`out`)
                    } catch (__t: Throwable) { __ex6 = __t; throw __t } finally {
                        try { c?.close() } catch (__ce: Throwable) { if (__ex6 == null) throw __ce else __ex6!!.addSuppressed(__ce) }
                    }
                } catch (ignored: Exception) {
                }
            } })
            (relay)!!.setDaemon(true)
            (relay)!!.start()
            var t0: Long = System.currentTimeMillis()
            var ms: Long = AetherEngine.probeUrlOnce(socksPort, 1000, (("http://127.0.0.1:" + httpPort) + "/"))
            var elapsed: Long = (System.currentTimeMillis() - t0)
            check("probe-slow-drip-deadline", ((ms == Health.PING_FAILED) && (elapsed < (3000).toLong())))
            (http)!!.close()
            (socks)!!.close()
            var svc: String? = read("IcyVpnService.kt")
            var main: String? = read("MainActivity.kt")
            var widget: String? = read("IcyWidgetProvider.kt")
            var aether: String? = read("AetherEngine.kt")
            var health: String? = read("Health.kt")
            check("fetch-gate-scan-resync", ((java.util.regex.Pattern.compile("syncFetchGate\\(\\)\\n").split((svc)!!))!!.size >= 5))
            check("onlost-not-onavailable", (!((svc)!!.contains("onAvailable(network)\n")) && (svc)!!.contains("lastNetworkEventMs = (0).toLong()")))
            check("probe-host-memory", (svc)!!.contains("lastProbeUrlIndex = Math.max(0, (winnerIdx)!!.`get`())"))
            check("stats-direct-only-counted", (svc)!!.contains("!(Health.statsHasDirectTag(raw))"))
            check("stop-clears-stale-exit", (svc)!!.contains("No stale session data on Home"))
            check("notification-status-title", ((svc)!!.contains("notif_connected_title") || (svc)!!.contains("+ (name.isEmpty() ? \"\" : \" — \" + name)")))
            check("notification-gen-guard", (svc)!!.contains("genAtBuild != (generation)!!.`get`()"))
            check("session-duration-preserved", (svc)!!.contains("if ((startedAt == (0).toLong())) {\n                startedAt = System.currentTimeMillis()"))
            check("update-pending-validated", ((main)!!.contains("validPendingUpdateTag()") && (main)!!.contains("compareVersions(tag, currentVersion()) <= 0")))
            check("update-quiet-no-toast", (main)!!.contains("if (!(updateCheckQuiet)) {\n                        runOnUiThread"))
            check("update-inflight-guard", (main)!!.contains("(updateCheckInFlight)!!.compareAndSet(false, true)"))
            check("widget-only-config-name", ((!((widget)!!.contains("widget_ping")) && !((widget)!!.contains("widget_speed"))) && !((widget)!!.contains("directDownBytes"))))
            check("aether-stop-port-verify", (aether)!!.contains("Orphan child may still hold a port"))
            check("aether-scan-remember-tree", (aether)!!.contains("rememberTree(process)"))
            check("health-probe-deadline", (health)!!.contains("probe-deadline"))
            // Owner constraints stay.
            check("home-scrollable-kept", (main)!!.contains("(scroll)!!.setFillViewport(true)"))
            check("update-default-repo-kept", "IcyClient/IcyNG".equals(Updater.DEFAULT_REPO))
            // Security batch (audit v2.48).
            check("redact-new-schemes", ((!((Health.redact("trojan-go://u:p@h:443"))!!.contains("u:p")) && !((Health.redact("socks5h://u:p@h:1080"))!!.contains("u:p"))) && !((Health.redact("naive+https://u:p@h"))!!.contains("u:p"))))
            check("redact-json-secretkey", (!((Health.redact("{\"secretKey\":\"abc123\"}"))!!.contains("abc123")) && !((Health.redact("{\"wg_private_key\":\"xyz789\"}"))!!.contains("xyz789"))))
            var xray: String? = read("XrayConfig.kt")
            var profile: String? = read("Profile.kt")
            check("freedom-redirect-rejected", (xray)!!.contains("custom config direct redirect"))
            check("iran-direct-tun-scoped", ((java.util.regex.Pattern.compile("tun-in").split((xray)!!))!!.size >= 3))
            check("tunnel-target-validated", (xray)!!.contains("custom config tunnel target private"))
            check("dns-list-guard", (profile)!!.contains("privateEndpointList(`param`(\"dns\"))"))
            check("no-lowest-ping-country-trial", (!((svc)!!.contains("bestCountryCc")) && (svc)!!.contains("waitSocks(enginePort, -1L")))
            check("scan-round-no-overall-cap-doc", ((aether)!!.contains("no\n            // overall scan cap") || (aether)!!.contains("overall scan cap")))
            (System.out)!!.println((((("V248: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
