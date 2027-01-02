package com.ali.icyng

import java.util.*

open class V277Test {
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
            // PattNG-like scan: engine scans on connect, first ok wins,
            // no quick-reconnect, manual scan stops at first healthy.
            var ae: Profile? = Profile.parse("aether://?protocol=masque&scan=turbo#ae")
            var args: MutableList<String?>? = AetherEngine.buildArgs(ae, "/tmp/lib", "/tmp/state")
            check("scan-not-on-connect", !((args)!!.contains("--scan")))
            check("scan-no-quick-reconnect", !((args)!!.contains("--quick-reconnect")))
            check("scan-manual-required-empty", AetherEngine.needsManualScan(ae))
            (ae)!!.manualScan = true
            var margs: MutableList<String?>? = AetherEngine.buildArgs(ae, "/tmp/lib", "/tmp/state")
            check("manual-scan-args", (((margs)!!.contains("--scan") && (margs)!!.contains("turbo")) && (margs)!!.contains("--no-quick-reconnect")))
            var s: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            check("scan-none-not-enough", !((s)!!.enoughCandidates(1)))
            (s)!!.record("1.1.1.1:443", (300).toLong())
            check("scan-first-healthy-enough", (s)!!.enoughCandidates(1))
            (s)!!.record("2.2.2.2:443", (50).toLong())
            check("scan-first-wins-not-lowest", "1.1.1.1:443".equals((s)!!.bestEndpoint()))
            // addManual dedupe within one import
            var p1: Profile? = Profile.parse("vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#X")
            var p2: Profile? = Profile.parse("vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#X")
            var cur: MutableList<Profile?>? = ArrayList<Profile?>()
            var added: Int = Subscription.addManual(cur, java.util.Arrays.asList(p1, p2))
            check("addmanual-dedupe", ((added == 1) && ((cur)!!.size == 1)))
            // FakeDNS pool proxied before LAN direct
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.fakeDns = true
            (o)!!.lanBypass = true
            var cfg: String? = XrayConfig.build(p1, o)
            check("fakedns-pool-proxy", ((cfg)!!.contains("198.18.0.0/15") && ((cfg)!!.indexOf("198.18.0.0/15") < (cfg)!!.indexOf("geoip:private"))))
            // version/UA
            var gradle: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/build.gradle")))!!, charset("UTF-8"))
            check("version-27900", ((gradle)!!.contains("versionCode 33000") && (gradle)!!.contains("versionName '3.04'")))
            check("ua-current", (Subscription.DEFAULT_USER_AGENT)!!.equals("IcyNG/2.88"))
            check("naive-removed", Profile.parse("naive+https://example.com:443#N") == null)
            var psi: Profile? = Profile.parse("aether://?protocol=masque&psiphon=only&psiphon_tactics_mode=off&psiphon_tactics=%7B%22x%22%3A1%7D#P")
            check("psiphon-tactics-off-no-overlay", !((AetherEngine.buildArgs(psi, "/tmp/lib", "/tmp/state", 1819, 1821))!!.contains("--psiphon-config")))
            var psi2: Profile? = Profile.parse("aether://?protocol=masque&psiphon=only&psiphon_tactics=%7B%22x%22%3A1%7D#P")
            check("psiphon-tactics-on-overlay", (AetherEngine.buildArgs(psi2, "/tmp/lib", "/tmp/state", 1819, 1821))!!.contains("--psiphon-config"))
            (System.out)!!.println((((("V277Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
