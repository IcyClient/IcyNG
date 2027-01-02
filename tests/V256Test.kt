package com.ali.icyng

open class V256Test {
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
        internal @JvmStatic fun readRoot(rel: String?): String? {
            __loop2@ for (base in arrayOf(".", "source", (java.lang.String.valueOf(System.getProperty("user.home")) + "/workspace/projects/icyng/source"))) {
                var f: java.io.File? = java.io.File(((base + "/") + rel))
                if ((f)!!.exists()) {
                    return String((java.nio.file.Files.readAllBytes((f)!!.toPath()))!!, charset("UTF-8"))
                }
            }
            return ""
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Aether random session port: args bind the given
            // port, allocation is session-owned, hop uses live port.
            var ae256: Profile? = Profile.parse("aether://?protocol=masque#ae")
            var cfg: String? = java.lang.String.join(" ", AetherEngine.buildArgs(ae256, "/n", "/s", 45678, 45679))
            check("aether-session-port", ((cfg)!!.contains("--bind 127.0.0.1:45678") && !((cfg)!!.contains("127.0.0.1:1819"))))
            check("aether-legacy-default-port", (java.lang.String.join(" ", AetherEngine.buildArgs(ae256, "/n", "/s")))!!.contains("--bind 127.0.0.1:1819"))
            var aeSrc: String? = read("AetherEngine.kt")
            check("aether-allocates-random", ((aeSrc)!!.contains("allocateSessionPort") && (aeSrc)!!.contains("sessionOwner = this")))
            var svc: String? = read("IcyVpnService.kt")
            check("engine-hop-live-port", ((svc)!!.contains("buildSocksHop((o)!!.engineSocksPort") && !((svc)!!.contains("singBoxEngine"))))
            // Interim 1xx skipped (v2.56): 103 + 100 then final 200.
            check("interim-classify", (((Health.isInterimStatus(100) && Health.isInterimStatus(103)) && !(Health.isInterimStatus(101))) && !(Health.isInterimStatus(200))))
            run {
                var response: String? = (((("HTTP/1.1 103 Early Hints\r\n" + "Link: </x>; rel=preload\r\n\r\n") + "HTTP/1.1 100 Continue\r\n\r\n") + "HTTP/1.1 200 OK\r\n") + "Content-Length: 5\r\n\r\nhello")
                val body: java.io.ByteArrayOutputStream? = java.io.ByteArrayOutputStream()
                var r: Health.SocksHttpResponse? = Health.exchangeHttp(java.io.ByteArrayInputStream((response)!!.toByteArray(charset("UTF-8"))), java.io.ByteArrayOutputStream(), "example.invalid", 0, "/", null, object : Health.SocksBodySink { override fun write(buf: ByteArray?, off: Int, len: Int): Boolean { return run __lam3@{
                    (body)!!.write((buf)!!, off, len)
                    return@__lam3 true
                } } })
                check("interim-final-status", ((r)!!.status == 200))
                check("interim-body", "hello".equals((body)!!.toString("UTF-8")))
                check("interim-headers-not-polluted", ((r)!!.header("link"))!!.isEmpty())
            }
            run {
                // Endless interim responses are capped, not a hang.
                var sb2: StringBuilder? = StringBuilder()
                var i____loop4: Int = 0
                __loop4@ while ((i____loop4 < 10)) {
                    (sb2)!!.append("HTTP/1.1 103 Early Hints\r\n\r\n")
                    i____loop4++
                }
                var capped: Boolean = false
                try {
                    Health.exchangeHttp(java.io.ByteArrayInputStream(((sb2)!!.toString())!!.toByteArray(charset("UTF-8"))), java.io.ByteArrayOutputStream(), "example.invalid", 0, "/", null, object : Health.SocksBodySink { override fun write(buf: ByteArray?, off: Int, len: Int): Boolean { return true } })
                } catch (e: Exception) {
                    capped = true
                }
                check("interim-capped", capped)
            }
            // Geo set transactional (v2.56): second install fails
            // (target is a directory) -> first file restored.
            run {
                var dir: java.io.File? = (java.nio.file.Files.createTempDirectory("geo256"))!!.toFile()
                var ip: java.io.File? = java.io.File(dir, "geoip.dat")
                var site: java.io.File? = java.io.File(dir, "geosite.dat")
                java.nio.file.Files.write(((ip)!!.toPath())!!, "old-ip".toByteArray(charset("UTF-8")))
                (site)!!.mkdirs()
                // install of geosite must fail
                var dl1: java.io.File? = java.io.File(dir, "dl1")
                var dl2: java.io.File? = java.io.File(dir, "dl2")
                fun geoFix(vararg codes: String): String {
                    var sb = StringBuilder()
                    for (c in codes) { sb.append(10.toChar()); sb.append((c.length + 2).toChar()); sb.append(10.toChar()); sb.append(c.length.toChar()); sb.append(c) }
                    return sb.toString()
                }
                java.nio.file.Files.write(((dl1)!!.toPath())!!, geoFix("new-ip", "private", "ir").toByteArray(charset("UTF-8")))
                java.nio.file.Files.write(((dl2)!!.toPath())!!, geoFix("new-site", "category-ir", "category-ads-all", "category-porn").toByteArray(charset("UTF-8")))
                var threw: Boolean = false
                try {
                    GeoUpdate.installGeoSet(dir, java.util.Arrays.asList("geoip.dat", "geosite.dat"), java.util.Arrays.asList(dl1, dl2), java.util.Arrays.asList(Updater.sha256Hex(dl1), Updater.sha256Hex(dl2)))
                } catch (e: Exception) {
                    threw = true
                }
                check("geo-set-failure-throws", threw)
                check("geo-set-restored", "old-ip".equals(String((java.nio.file.Files.readAllBytes((ip)!!.toPath()))!!, charset("UTF-8"))))
                // Hash mismatch: nothing changes, false.
                (site)!!.delete()
                java.nio.file.Files.write(((site)!!.toPath())!!, "old-site".toByteArray(charset("UTF-8")))
                var ok: Boolean = GeoUpdate.installGeoSet(dir, java.util.Arrays.asList("geoip.dat", "geosite.dat"), java.util.Arrays.asList(dl1, dl2), java.util.Arrays.asList(Updater.sha256Hex(dl1), "00"))
                check("geo-set-hash-mismatch", (!(ok) && "old-ip".equals(String((java.nio.file.Files.readAllBytes((ip)!!.toPath()))!!, charset("UTF-8")))))
                // Happy path installs both.
                ok = GeoUpdate.installGeoSet(dir, java.util.Arrays.asList("geoip.dat", "geosite.dat"), java.util.Arrays.asList(dl1, dl2), java.util.Arrays.asList(Updater.sha256Hex(dl1), Updater.sha256Hex(dl2)))
                check("geo-set-installs", ((ok && String((java.nio.file.Files.readAllBytes((ip)!!.toPath()))!!, charset("UTF-8")).contains("new-ip")) && String((java.nio.file.Files.readAllBytes((site)!!.toPath()))!!, charset("UTF-8")).contains("new-site")))
            }
            // goAsync replaced by JobService (v2.56).
            var job: String? = read("FetchJobService.kt")
            check("fetch-job-service", (((job)!!.contains(": JobService()") && (job)!!.contains("(b)!!.setExpedited(true)")) && (job)!!.contains("jobFinished(params, false)")))
            check("receivers-use-job", ((((read("FreeConfigFetcher.kt"))!!.contains("FetchJobService.schedule") && (read("SubscriptionFetcher.kt"))!!.contains("FetchJobService.schedule")) && !((read("FreeConfigFetcher.kt"))!!.contains("goAsync()"))) && !((read("SubscriptionFetcher.kt"))!!.contains("goAsync()"))))
            check("fetch-job-manifest", ((readRoot("app/src/main/AndroidManifest.xml"))!!.contains("FetchJobService") && (readRoot("app/src/main/AndroidManifest.xml"))!!.contains("BIND_JOB_SERVICE")))
            // Was-connected after update (v2.56).
            check("was-connected-persist", (((svc)!!.contains("persistWasConnected(true, activeId)") && (svc)!!.contains("persistWasConnected(false, \"\")")) && (svc)!!.contains("setWasConnectedCommit(connected,")))
            var boot: String? = read("BootReceiver.kt")
            check("was-connected-reconnect", (((boot)!!.contains("ACTION_MY_PACKAGE_REPLACED") && (boot)!!.contains("wasConnected")) && (boot)!!.contains("wasConnectedProfileId")))
            check("was-connected-not-in-backup", (!(StoreData.backupSettingAllowed("wasConnected")) && StoreData.backupSettingAllowed("exitIpAuto")))
            // Exit-IP auto toggle (v2.56).
            // batch8-priv1: exit-IP lookup is opt-in (default off),
            // matching the settings toggle default.
            check("exit-ip-auto-gate", (svc)!!.contains("getBool(\"exitIpAuto\", false)"))
            check("exit-ip-auto-ui", (read("MainActivity.kt"))!!.contains("\"exitIpAuto\""))
            // setUnderlyingNetworks (v2.56).
            check("underlying-networks", (((svc)!!.contains("setUnderlyingNetworks(") && (svc)!!.contains("NET_CAPABILITY_NOT_VPN")) && (svc)!!.contains("applyUnderlyingNetworks(physical)")))
            // Minify (v2.56): R8 in manual build + keep rules.
            check("minify-r8", (((readRoot("build-manual.sh"))!!.contains("com.android.tools.r8.R8") && (readRoot("app/proguard-rules.pro"))!!.contains("-keep class libv2ray.**")) && (readRoot("app/build.gradle"))!!.contains("minifyEnabled true")))
            // Audit follow-ups (v2.56 second pass).
            check("sub-interim-1xx", (read("Subscription.kt"))!!.contains("Health.isInterimStatus((resp)!!.code)"))
            check("readline-overlong-throws", (read("Health.kt"))!!.contains("HTTP line too long"))
            check("aether-wait-greeting", (read("AetherEngine.kt"))!!.contains("greeting reply before counting it ready"))
            check("was-connected-revoke-error-clear", ((svc)!!.contains("onRevoke()") && (svc)!!.contains("if ((statusCode == ST_ERROR)) {\n            persistWasConnected")))
            check("geo-no-copy-over", !((read("GeoUpdate.kt"))!!.contains("copy(tmp, target)")))
            check("geo-recovery", ((read("GeoUpdate.kt"))!!.contains("recoverGeoSet") && (svc)!!.contains("GeoUpdate.recoverGeoSet(dir)")))
            check("exit-ip-status-and-url", ((svc)!!.contains("(r)!!.status == 200") && (svc)!!.contains("\"connInfoUrl\"")))
            check("geo-card-guard", (read("MainActivity.kt"))!!.contains("(geo)!!.setEnabled(false)"))
            check("exit-row-manual-check", (read("MainActivity.kt"))!!.contains("(exitRow)!!.setOnClickListener"))
            var scan: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            check("scan-none-not-enough", !((scan)!!.enoughCandidates(1)))
            (scan)!!.nextRound()
            (scan)!!.record("9.9.9.9:443", (400).toLong())
            check("scan-has-result", ((scan)!!.hasResult() && "9.9.9.9:443".equals((scan)!!.bestEndpoint())))
            (scan)!!.record("1.1.1.1:443", (50).toLong())
            check("scan-first-healthy-wins", "9.9.9.9:443".equals((scan)!!.bestEndpoint()))
            (scan)!!.cancel()
            check("scan-cancel-late-ignored", (!((scan)!!.record("2.2.2.2:443", (10).toLong())) && "9.9.9.9:443".equals((scan)!!.bestEndpoint())))
            check("scan-caller-single-session", (read("MainActivity.kt"))!!.contains("single engine scan session"))
            var aeNo: Profile? = Profile()
            (aeNo)!!.protocol = "aether"
            check("endpoint-none-not-fixed", !(AetherEngine.hasFixedEndpoint(aeNo)))
            (aeNo)!!.address = "1.2.3.4"
            (aeNo)!!.port = 443
            check("endpoint-saved-fixed", AetherEngine.hasFixedEndpoint(aeNo))
            check("endpoint-quick-reconnect-on-connect", ((AetherEngine.buildArgs(aeNo, "/x", "/y"))!!.contains("--quick-reconnect"))) // R3-23
            check("endpoint-no-manual-required", !((read("AetherEngine.kt"))!!.contains("NO_ENDPOINT_SAVED")))
            check("exit-info-complete-variable", (read("MainActivity.kt"))!!.contains("(exitView)!!.setMaxLines(2)"))
            check("update-fixed-repo-web", ("https://github.com/IcyClient/IcyNG/releases/latest".equals(Updater.latestUrl()) && !((read("Updater.kt"))!!.contains("api.github.com/repos"))))
            check("update-tag-redirect", ("v2.56".equals(Updater.tagFromLocation("https://github.com/IcyClient/IcyNG/releases/tag/v2.56")) && (Updater.tagFromLocation("https://github.com/IcyClient/IcyNG/releases"))!!.isEmpty()))
            check("update-tag-atom-prerelease", "2.57-beta1".equals(Updater.tagFromAtom(("<entry><link href=\"https://github.com/IcyClient" + "/IcyNG/releases/tag/2.57-beta1\"/></entry>"))))
            var assets: MutableList<Updater.Asset?>? = Updater.parseExpandedAssets(((("<a href=\"/IcyClient/IcyNG/releases/download/v2.56" + "/IcyNG-v2.56-arm64-v8a.apk\">x</a>") + "<a href=\"/IcyClient/IcyNG/releases/download/v2.56") + "/public-key.asc\">k</a>"), "v2.56")
            check("update-assets-parse", ((((assets)!!.size == 2) && (((assets)!!.`get`(0))!!.name)!!.endsWith("arm64-v8a.apk")) && (((assets)!!.`get`(0))!!.url)!!.startsWith("https://github.com/")))
            check("update-no-repo-field", (!((read("MainActivity.kt"))!!.contains("updateRepo")) && (read("MainActivity.kt"))!!.contains("update_prerelease")))
            (System.out)!!.println((((("V256: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
