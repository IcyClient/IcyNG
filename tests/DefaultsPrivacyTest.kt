package com.ali.icyng

/** Keeper: PattNG-defect items 6/13/14/15 defaults+consent. */
object DefaultsPrivacyTest {
    private var pass = 0
    private var fail = 0
    private fun ok(name: String, cond: Boolean) {
        if (cond) { pass++; println("PASS $name") }
        else { fail++; println("FAIL $name") }
    }
    @JvmStatic fun main(args: Array<String?>?) {
        // R3-28: DNS defaults are the reference 8.8.8.8 pair;
        // a stored user choice is preserved (only
        // defaults/fallbacks changed).
        val o = XrayConfig.Options()
        ok("dns-default-google",
            o.dnsServer == "https://8.8.8.8/dns-query" &&
            o.vpnDns == "8.8.8.8")
        ok("tun-dns-fallback-google",
            XrayConfig.tunDnsServer("not-an-ip") == "8.8.8.8" &&
            XrayConfig.tunDnsServer("9.9.9.9") == "9.9.9.9")
        ok("normalize-dns-empty-google",
            XrayConfig.normalizeDns("", "plain") ==
                "https://8.8.8.8/dns-query")
        // R3-13/R3-44: probe URL and blockQuic defaults.
        ok("options-probe-and-quic-defaults",
            o.probeUrl ==
                "https://www.gstatic.com/generate_204" &&
            o.blockQuic)
        // R3-13: real-delay default/second are gstatic/google.
        ok("probe-default-gstatic",
            Health.REAL_DELAY_URL_DEFAULT ==
                "https://www.gstatic.com/generate_204" &&
            Health.REAL_DELAY_URL_SECOND ==
                "https://www.google.com/generate_204")
        ok("probe-targets-order",
            Health.probeTargets(null)!![0] ==
                Health.REAL_DELAY_URL_DEFAULT &&
            Health.probeTargets(null)!![1] ==
                Health.REAL_DELAY_URL_SECOND)
        ok("probe-user-url-preserved",
            Health.realDelayUrl("https://example.com/generate_204") ==
                "https://example.com/generate_204")
        // #14 no external IP check by default.
        ok("exit-ip-no-default-call",
            ExitInfo.resolveInfoUrl("", false) == "" &&
            ExitInfo.resolveInfoUrl(null, false) == "")
        ok("exit-ip-consented-fallback",
            ExitInfo.resolveInfoUrl("", true) ==
                ExitInfo.DEFAULT_INFO_URL)
        ok("exit-ip-user-url-preserved",
            ExitInfo.resolveInfoUrl("https://example.com/geo", false) ==
                "https://example.com/geo")
        ok("exit-ip-http-user-url-not-used",
            ExitInfo.resolveInfoUrl("http://example.com/geo", false) == "")
        // #6 http subscription: per-subscription explicit
        // consent, default off, https always fine.
        val sub = Subscription()
        ok("http-sub-default-off", !sub.allowInsecureHttp)
        ok("http-sub-no-consent-rejected",
            Subscription.validateUrl(
                "http://example.com/sub", false) == "https-required")
        ok("http-sub-consent-allowed",
            Subscription.validateUrl(
                "http://example.com/sub", true) == "")
        ok("https-sub-no-consent-needed",
            Subscription.validateUrl(
                "https://example.com/sub", false) == "")
        println("DefaultsPrivacyTest pass=$pass fail=$fail")
        if (fail > 0) System.exit(1)
    }
}
