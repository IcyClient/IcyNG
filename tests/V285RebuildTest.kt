package com.ali.icyng

import java.nio.file.*
import java.util.*

open class V285RebuildTest {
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
        @JvmStatic fun main(a: Array<String?>?) {
            // Psiphon unknown final = fail/reconnect, never keep Connected
            check("region-unknown-retry", (Health.regionAction("SE", "", 0, 4, true) == Health.RegionAction.RETRY_VERIFY))
            check("region-unknown-final-reconnect", (Health.regionAction("SE", "", 3, 4, true) == Health.RegionAction.RECONNECT))
            check("region-unknown-final-fail", (Health.regionAction("SE", "", 3, 4, false) == Health.RegionAction.FAIL))
            check("region-exact-keep", (Health.regionAction("SE", "SE", 0, 4, true) == Health.RegionAction.KEEP))
            check("region-mismatch-reconnect", (Health.regionAction("SE", "NL", 0, 4, true) == Health.RegionAction.RECONNECT))
            // Telegram cap keeps log tail, <=4096
            var sb: StringBuilder? = StringBuilder("head\n")
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 600)) {
                (((sb)!!.append("line"))!!.append(i____loop1))!!.append("\n")
                i____loop1++
            }
            (sb)!!.append("LASTLOG")
            var capped: String? = Feedback.capForTelegram((sb)!!.toString())
            check("telegram-cap", ((((capped)!!.length <= 4096) && (capped)!!.contains("LASTLOG")) && (capped)!!.contains("truncated")))
            check("telegram-deeplink", (Feedback.telegramBotDeepLink())!!.equals("https://t.me/IcyClientbot"))
            // Sanitize leaks
            var s: String? = Feedback.sanitize("call +98 912 345 6789 or 09123456789 server.example.com:443 https://host/sub/abc123 password: my secret phrase sni=hidden.example.com")
            check("sanitize-phone", (!((s)!!.contains("912")) && !((s)!!.contains("0912"))))
            check("sanitize-host", (!((s)!!.contains("server.example.com")) && !((s)!!.contains("hidden.example.com"))))
            check("sanitize-url", !((s)!!.contains("host/sub")))
            check("sanitize-password", !((s)!!.contains("secret phrase")))
            // Help turbo default fa/en + sample
            var en: String? = Files.readString(Path.of("app/src/main/res/values/strings.xml"))
            var fa: String? = Files.readString(Path.of("app/src/main/res/values-fa/strings.xml"))
            check("help-turbo-en", ((en)!!.contains("Turbo is the default") && (en)!!.contains("scan=turbo#Aether")))
            check("help-turbo-fa", ((fa)!!.contains("Turbo پیش‌فرض") && (fa)!!.contains("scan=turbo#Aether")))
            check("help-no-balanced-default", (!((en)!!.contains("Balanced is the default")) && !((fa)!!.contains("Balanced پیش‌فرض"))))
            // Speed calc
            check("speed-bps", (SpeedTest.bps((1000000).toLong(), (1000).toLong()) == 8000000L))
            check("speed-median", (SpeedTest.median(java.util.Arrays.asList(30L, 10L, 20L)) == 20L))
            check("speed-cancel", (SpeedTest().isCancelled() == false))
            // Prerelease tag with build metadata dash is stable
            check("prerelease-buildmeta", !(Updater.isPrereleaseTag("v2.85+build-1")))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
