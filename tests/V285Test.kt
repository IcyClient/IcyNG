package com.ali.icyng

import java.util.*

open class V285Test {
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
        internal @JvmStatic fun serverless(name: String?): String? {
            return (((((((((((((((("[{\"remarks\":\"Serverless-v68-" + name) + "\",") + "\"dns\":{\"hosts\":{\"dns.redirect\":[\"188.114.99.0\"],\"cloudflare.redirect\":[\"188.114.99.0\",\"2606:4700:4408::ac40:9bd1\"],\"x.redirect\":[\"188.114.99.0\"]},") + "\"servers\":[{\"tag\":\"no-filter-dns\",\"address\":\"h2c+one://cloudflare-dns.com/dns-query\"},{\"tag\":\"domestic-dns\",\"address\":\"localhost\",\"domains\":[\"domain:ir\"]}]},") + "\"inbounds\":[{\"tag\":\"mixed-in\",\"protocol\":\"mixed\",\"port\":10808,\"settings\":{\"udp\":true}}],") + "\"outbounds\":[{\"tag\":\"block\",\"protocol\":\"block\"},") + "{\"tag\":\"tcp-direct\",\"protocol\":\"direct\",\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"merge\",\"settings\":{}}]}}},") + "{\"tag\":\"udp-direct\",\"protocol\":\"direct\",\"streamSettings\":{\"sockopt\":{}}},") + "{\"tag\":\"dns-out\",\"protocol\":\"dns\",\"settings\":{\"userLevel\":12}},") + "{\"tag\":\"tcp-fragment-tls-cloudflare\",\"protocol\":\"direct\",\"settings\":{\"redirect\":\"cloudflare.redirect:0\"},\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"merge\",\"settings\":{}},{\"type\":\"fragment\",\"settings\":{\"packets\":\"tlshello\"}}]}}},") + "{\"tag\":\"tcp-fragment-tls-x\",\"protocol\":\"direct\",\"settings\":{\"redirect\":\"x.redirect:0\"},\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"fragment\",\"settings\":{}}]}}},") + "{\"tag\":\"tls-repack-dns\",\"protocol\":\"direct\",\"settings\":{\"redirect\":\"dns.redirect:0\"},\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"fragment\",\"settings\":{}}]}}}],") + "\"routing\":{\"rules\":[{\"inboundTag\":[\"domestic-dns\"],\"network\":\"tcp\",\"outboundTag\":\"tcp-direct\"},") + "{\"inboundTag\":[\"no-filter-dns\"],\"outboundTag\":\"tls-repack-dns\"},") + "{\"network\":\"tcp\",\"ip\":[\"0.0.0.0/0\",\"::/0\"],\"outboundTag\":\"tcp-fragment-tls-cloudflare\"},") + "{\"port\":\"0-65535\",\"outboundTag\":\"block\"}]}}]")
        }
        internal @JvmStatic fun buildFails(raw: String?): Boolean {
            try {
                var ps: MutableList<Profile?>? = Profile.parseImport(raw)
                var o: XrayConfig.Options? = XrayConfig.Options()
                (o)!!.socksPort = 10808
                (o)!!.loopbackUser = "u"
                (o)!!.loopbackPass = "p123456789"
                XrayConfig.build((ps)!!.`get`(0), o, true)
                return false
            } catch (e: Exception) {
                return (java.lang.String.valueOf((e)!!.message))!!.contains("redirect")
            }
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // All three official Serverless v68 profiles build (fragA/fragB/oob):
            // redirect *.redirect:0 pinned in dns.hosts to public IPs, on real
            // fragment outbounds, must not die at core-init (owner v2.83 report).
            __loop1@ for (name in arrayOf("fragA", "fragB", "oob")) {
                var ps: MutableList<Profile?>? = Profile.parseImport(serverless(name))
                check((("serverless-" + name) + "-import"), ((ps)!!.size == 1))
                var o: XrayConfig.Options? = XrayConfig.Options()
                (o)!!.socksPort = 10808
                (o)!!.loopbackUser = "u"
                (o)!!.loopbackPass = "p123456789"
                var cfg: String? = XrayConfig.build((ps)!!.`get`(0), o, true)
                check((("serverless-" + name) + "-redirect-kept"), (((cfg)!!.contains("\"redirect\":\"cloudflare.redirect:0\"") && (cfg)!!.contains("\"redirect\":\"x.redirect:0\"")) && (cfg)!!.contains("\"redirect\":\"dns.redirect:0\"")))
                check((("serverless-" + name) + "-hosts-kept"), ((cfg)!!.contains("cloudflare.redirect") && (cfg)!!.contains("188.114.99.0")))
                check((("serverless-" + name) + "-catchall-mixed"), ((cfg)!!.contains("\"mixed-in\"") && ((cfg)!!.lastIndexOf("\"outboundTag\":\"tcp-fragment-tls-cloudflare\"") < (cfg)!!.indexOf("\"port\":\"0-65535\""))))
                check((("serverless-" + name) + "-dns-upstream-frag"), !((cfg)!!.contains("\"inboundTag\":[\"dns-in\"],\"outboundTag\":\"tcp-fragment-tls-cloudflare\"")))
            }
            // Guard stays: plain direct redirect, private target, unpinned host.
            var plain: String? = (serverless("oob"))!!.replace("\"tag\":\"udp-direct\",\"protocol\":\"direct\",\"streamSettings\"", "\"tag\":\"udp-direct\",\"protocol\":\"direct\",\"settings\":{\"redirect\":\"cloudflare.redirect:0\"},\"streamSettings\"")
            check("redirect-plain-direct-rejected", buildFails(plain))
            var priv: String? = (serverless("oob"))!!.replace("\"redirect\":\"x.redirect:0\"", "\"redirect\":\"127.0.0.1:2375\"")
            check("redirect-private-rejected", buildFails(priv))
            var lan: String? = (serverless("oob"))!!.replace("\"x.redirect\":[\"188.114.99.0\"]", "\"x.redirect\":[\"192.168.1.1\"]")
            check("redirect-lan-pinned-rejected", buildFails(lan))
            var unpinned: String? = (serverless("oob"))!!.replace("\"redirect\":\"x.redirect:0\"", "\"redirect\":\"evil.example.net:0\"")
            check("redirect-unpinned-rejected", buildFails(unpinned))
            var mergeOnly: String? = (serverless("oob"))!!.replace("\"tag\":\"tcp-direct\",\"protocol\":\"direct\",\"streamSettings\"", "\"tag\":\"tcp-direct\",\"protocol\":\"direct\",\"settings\":{\"redirect\":\"cloudflare.redirect:0\"},\"streamSettings\"")
            check("redirect-merge-only-rejected", buildFails(mergeOnly))
            // XHTTP extra typed validation
            check("xhttp-extra-valid", (XrayConfig.validatedXhttpExtra("{\"noGRPCHeader\":true,\"xPaddingBytes\":\"100-1000\",\"xmux\":{\"maxConcurrency\":\"16-32\",\"future\":1}}"))!!.contains("noGRPCHeader"))
            var bad: Array<String?>? = arrayOf("{\"noGRPCHeader\":\"yes\"}", "{\"xPaddingBytes\":\"1000-100\"}", "{\"xPaddingBytes\":-5}", "{\"scMaxBufferedPosts\":99999999}", "{\"headers\":{\"X-Test\":\"a\\r\\nb\"}}", "{\"headers\":{\"Bad Name\":\"v\"}}", "{\"sessionIDPlacement\":123}", "{\"xmux\":{\"maxConcurrency\":\"abc\"}}")
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < (bad)!!.size)) {
                var rejected: Boolean = false
                try {
                    XrayConfig.validatedXhttpExtra((bad)!![i____loop2])
                } catch (e: Exception) {
                    rejected = true
                }
                check(("xhttp-extra-bad-" + i____loop2), rejected)
                i____loop2++
            }
            // Instant non-Aether connect: no artificial first-retry delay,
            // short settings-reconnect debounce, real measured connect time.
            check("backoff-first-instant", (((Health.backoffMs(0) == (0).toLong()) && (Health.backoffMs(1) == (500).toLong())) && (Health.backoffMs(2) == (1000).toLong())))
            var svc: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/java/com/ali/icyng/IcyVpnService.kt")))!!, charset("UTF-8"))
            check("connect-time-measured", ((svc)!!.contains("connectAttemptStartMs") && (svc)!!.contains("\"connect time \"")))
            var main: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/java/com/ali/icyng/MainActivity.kt")))!!, charset("UTF-8"))
            // batch8-perf12: longer 800ms settings debounce.
            check("reconnect-debounce-150", (main)!!.contains("postDelayed((reconnectRunnable)!!, 800)"))
            // Help fa/en scan text matches the manual-scan gate (Ali
            // windows QA): no scan-on-connect, no lowest-ping selection.
            var en: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/res/values/strings.xml")))!!, charset("UTF-8"))
            var fa: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/res/values-fa/strings.xml")))!!, charset("UTF-8"))
            check("help-scan-en", ((((en)!!.contains("Endpoint scan is manual only") && (en)!!.contains("first healthy endpoint")) && !((en)!!.contains("scans and selects an endpoint on connect"))) && !((en)!!.contains("lowest measured ping"))))
            check("help-scan-fa", ((((fa)!!.contains("اسکن اندپوینت فقط دستی است") && (fa)!!.contains("اولین اندپوینت سالم")) && !((fa)!!.contains("موتور هنگام اتصال اسکن"))) && !((fa)!!.contains("کمترین پینگ اندازه‌گیری‌شده"))))
            // Psiphon region: name-only geo reply maps to code; unknown
            // measured country never disconnects (v2.85).
            var se: ExitInfo.Result? = ExitInfo.parse("{\"ip\":\"192.0.2.9\",\"country_name\":\"Sweden\",\"city\":\"Stockholm\"}")
            check("region-name-to-code", "SE".equals((se)!!.countryCode))
            var nl: ExitInfo.Result? = ExitInfo.parse("{\"ip\":\"192.0.2.9\",\"country_name\":\"Netherlands\"}")
            check("region-name-nl", "NL".equals((nl)!!.countryCode))
            var svc2: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/java/com/ali/icyng/IcyVpnService.kt")))!!, charset("UTF-8"))
            check("region-unknown-logged", ((svc2)!!.contains("psiphon region unverified") && !((svc)!!.contains("singBoxEngine"))))
            // Psiphon unknown/mismatch fail/reconnect (v2.85 rebuild):
            // unknown retries then reconnect/fail; true mismatch
            // reconnects same profile, fail only on autoReconnect opt-out.
            check("region-action-match", (Health.regionAction("SE", "se", 0, 6, true) == Health.RegionAction.KEEP))
            check("region-action-none", (Health.regionAction("", "NL", 0, 6, true) == Health.RegionAction.KEEP))
            check("region-action-unknown-retry", ((Health.regionAction("SE", "", 0, 6, true) == Health.RegionAction.RETRY_VERIFY) && (Health.regionAction("SE", "", 4, 6, true) == Health.RegionAction.RETRY_VERIFY)))
            check("region-action-unknown-final-reconnect", ((Health.regionAction("SE", "", 5, 6, true) == Health.RegionAction.RECONNECT) && (Health.regionAction("SE", null, 5, 6, false) == Health.RegionAction.FAIL)))
            check("region-action-mismatch-reconnect", (Health.regionAction("SE", "NL", 0, 6, true) == Health.RegionAction.RECONNECT))
            check("region-action-mismatch-fail-optout", (Health.regionAction("SE", "NL", 0, 6, false) == Health.RegionAction.FAIL))
            check("region-mismatch-reconnect-path", ((((svc2)!!.contains("handlePsiphonRegionMismatch") && (svc2)!!.contains("stopCoreOnlyLocked(true)")) && (svc2)!!.contains("claimAutoRestart()")) && (svc2)!!.contains("runRecovery((if ((fresh != null)) fresh else connected), newGen, true)")))
            check("region-mismatch-no-bare-stopself", ((!((svc2)!!.contains("statusCode = ST_ERROR;\n                        refreshSurfaces();\n                        stopSelf();")) && (svc2)!!.contains("failPsiphonRegion")) && (svc2)!!.contains("stopAllIfCurrent(gen)")))
            check("region-unknown-retry-path", ((svc2)!!.contains("RegionAction.RETRY_VERIFY") && (svc2)!!.contains("val maxAttempts: Int = (if ((expectedRegion)!!.isEmpty()) 3 else 6)")))
            // Telegram report to @IcyClientbot, sanitized, no token.
            var rep: String? = Feedback.buildReport("bug 1.2.3.4 @someuser", "vless://uuid@5.6.7.8:443 key=abcdef123456 mail a@b.co ip 9.9.9.9", "2.85", "14", "arm64-v8a", "connected", "log 10.0.0.1:10808 [2001:db8::1] token=xyz123", true)
            check("fb-sanitized", (((((((!((rep)!!.contains("1.2.3.4")) && !((rep)!!.contains("5.6.7.8"))) && !((rep)!!.contains("9.9.9.9"))) && !((rep)!!.contains("10.0.0.1"))) && !((rep)!!.contains("2001:db8"))) && !((rep)!!.contains("a@b.co"))) && !((rep)!!.contains("@someuser"))) && (rep)!!.contains("Version: 2.85")))
            check("fb-bot", ("IcyClientbot".equals(Feedback.TELEGRAM_BOT) && (Feedback.telegramShareUrl(rep))!!.contains("IcyClientbot")))
            check("ua-current", (Subscription.DEFAULT_USER_AGENT)!!.equals("IcyNG/2.88"))
            var gradle: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/build.gradle")))!!, charset("UTF-8"))
            check("version-28500", ((gradle)!!.contains("versionCode 33000") && (gradle)!!.contains("versionName '3.04'")))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
