package com.ali.icyng

import java.util.ArrayList
import java.util.HashMap

/** v2.22 regression tests from the two read-only audits:
 *  cleanup must not delete custom MITM/Serverless or consent-state
 *  profiles, exit info single-response validation, probe 0ms,
 *  subscription header clamps + lastPingKind, free sources off,
 *  backup settings round-trip, updater host allowlist. Synthetic. */
open class V222Test {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(name: String?, cond: Boolean) {
            if (cond) {
                passed++
                (System.out)!!.println(("PASS " + name))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + name))
            }
        }
        internal @JvmStatic fun prof(proto: String?, addr: String?, port: Int): Profile? {
            var p: Profile? = Profile()
            (p)!!.protocol = proto
            (p)!!.address = addr
            (p)!!.port = port
            (p)!!.name = (proto + "-test")
            (p)!!.id = (p)!!.computeId()
            return p
        }
        @JvmStatic fun main(args: Array<String?>?) {
            // Cleanup: custom MITM/Serverless (no address/port) survive.
            var mitm: Profile? = prof("custom", "", 0)
            ((mitm)!!.params)!!.put("customKind", "mitm")
            (mitm)!!.id = (mitm)!!.computeId()
            var serverless: Profile? = prof("custom", "", 0)
            ((serverless)!!.params)!!.put("customKind", "serverless")
            (serverless)!!.id = (serverless)!!.computeId()
            var list: MutableList<Profile?>? = ArrayList<Profile?>()
            (list)!!.add(mitm)
            (list)!!.add(serverless)
            var plan: Organize.CleanupPlan? = Organize.planCleanup(list)
            check("cleanup-keeps-custom", ((plan)!!.invalid)!!.isEmpty())
            // Cleanup: consent-state (insecure without consent) survives.
            var ins: Profile? = prof("vless", "example.com", 443)
            ((ins)!!.params)!!.put("security", "tls")
            ((ins)!!.params)!!.put("insecure", "1")
            (ins)!!.id = (ins)!!.computeId()
            var list2: MutableList<Profile?>? = ArrayList<Profile?>()
            (list2)!!.add(ins)
            check("cleanup-keeps-consent-state", ((Organize.planCleanup(list2))!!.invalid)!!.isEmpty())
            // Cleanup: structurally broken still planned.
            var broken: Profile? = prof("vless", "", 0)
            var list3: MutableList<Profile?>? = ArrayList<Profile?>()
            (list3)!!.add(broken)
            check("cleanup-plans-broken", (((Organize.planCleanup(list3))!!.invalid)!!.size == 1))
            // ExitInfo validation.
            var bad: ExitInfo.Result? = ExitInfo.parse("{\"ip\":\"1::2::3\",\"country_name\":\"Nowhere\",\"city\":\"X\"}")
            check("exit-invalid-ip-drops-place", ((!((bad)!!.hasIp()) && ((bad)!!.country)!!.isEmpty()) && ((bad)!!.city)!!.isEmpty()))
            var good: ExitInfo.Result? = ExitInfo.parse(("{\"ip\":\"203.0.113.7\",\"country_name\":\"Netherlands\"," + "\"city\":\"Amsterdam\"}"))
            check("exit-good", (((good)!!.hasIp() && "Netherlands".equals((good)!!.country)) && "Amsterdam".equals((good)!!.city)))
            var longCountry: ExitInfo.Result? = ExitInfo.parse((("{\"ip\":\"203.0.113.7\",\"country_name\":\"" + "A".repeat(80)) + "\",\"country_code\":\"NL\"}"))
            check("exit-country-name-validated", "NL".equals((longCountry)!!.country))
            check("exit-leading-zero-ipv4-rejected", !((ExitInfo.parse("{\"ip\":\"010.1.2.3\"}"))!!.hasIp()))
            check("exit-valid-ipv6", (ExitInfo.parse("{\"ip\":\"2001:db8::1\"}"))!!.hasIp())
            // Probe never 0 ms on success.
            check("probe-min-1ms", (Health.firstSuccessfulAttemptMs(longArrayOf((0).toLong()), booleanArrayOf(true)) == (1).toLong()))
            check("probe-failed-minus1", (Health.firstSuccessfulAttemptMs(longArrayOf((5).toLong()), booleanArrayOf(false)) == Health.PING_FAILED))
            // Subscription headers: negative/malformed keep prior, clamps.
            var sub: Subscription? = Subscription()
            (sub)!!.uploadBytes = (100).toLong()
            (sub)!!.totalBytes = (1000).toLong()
            var h: MutableMap<String?, String?>? = HashMap<String?, String?>()
            (h)!!.put("subscription-userinfo", "upload=-5; download=abc; total=-1; expire=-9")
            (h)!!.put("support-url", "http://example.com/support")
            (h)!!.put("device-limit", "999999999999")
            (h)!!.put("quota-period", "x".repeat(200))
            (sub)!!.applyHeaders(h)
            check("sub-headers-negative-ignored", (((sub)!!.uploadBytes == (100).toLong()) && ((sub)!!.totalBytes == (1000).toLong())))
            check("sub-support-https-only", ((sub)!!.supportUrl)!!.isEmpty())
            check("sub-device-limit-clamped", ((sub)!!.deviceLimit == 100000))
            check("sub-quota-period-capped", (((sub)!!.quotaPeriod)!!.length == 64))
            // Absent fields keep prior values (audit v2.26: omission
            // must not wipe announce/support/quota/device-limit).
            (sub)!!.applyHeaders(HashMap<String?, String?>())
            check("sub-headers-absent-preserved", ((((sub)!!.quotaPeriod)!!.length == 64) && ((sub)!!.deviceLimit == 100000)))
            // Subscription merge preserves lastPingKind.
            var old: Profile? = prof("vless", "example.com", 443)
            (old)!!.subscriptionId = "sub1"
            (old)!!.pingMs = (50).toLong()
            (old)!!.tcpPingMs = (30).toLong()
            (old)!!.lastPingKind = "tcp"
            var fresh: Profile? = prof("vless", "example.com", 443)
            var owner: Subscription? = Subscription()
            (owner)!!.id = "sub1"
            (owner)!!.url = "https://example.com/sub"
            var cur: MutableList<Profile?>? = ArrayList<Profile?>()
            (cur)!!.add(old)
            var fr: MutableList<Profile?>? = ArrayList<Profile?>()
            (fr)!!.add(fresh)
            var mr: Subscription.MergeResult? = Subscription.merge(cur, owner, fr, "", false)
            check("sub-merge-ping-cleared", (((((mr)!!.profiles)!!.size == 1) && ((((mr)!!.profiles)!!.`get`(0))!!.pingMs == (-(2)).toLong())) && ((((mr)!!.profiles)!!.`get`(0))!!.lastPingKind)!!.isEmpty()))
            // Free sources: all off is representable and stays off.
            check("free-csv-off", "off".equals(FreeConfigs.enabledCsv(ArrayList<FreeConfigs.Source?>())))
            check("free-off-stays-off", (FreeConfigs.enabledSources("off"))!!.isEmpty())
            check("free-default-on", !((FreeConfigs.enabledSources(""))!!.isEmpty()))
            // Backup settings round-trip through StoreData encode/decode.
            var d: StoreData.Data? = StoreData.Data()
            ((d)!!.settings)!!.put("theme", "s:teal")
            ((d)!!.settings)!!.put("allowInsecureUser", "b:true")
            ((d)!!.settings)!!.put("socksPort", "i:10809")
            var back: StoreData.Data? = StoreData.decode(StoreData.encode(d))
            // Corrected v2.24 (audit): backup settings are allowlisted;
            // allowInsecureUser/socksPort never round-trip in a backup.
            check("backup-settings-roundtrip", (("s:teal".equals(((back)!!.settings)!!.`get`("theme")) && !(((back)!!.settings)!!.containsKey("allowInsecureUser"))) && !(((back)!!.settings)!!.containsKey("socksPort"))))
            // Updater host allowlist rejects before any network use.
            var rejectedHttp: Boolean = false
            var rejectedHost: Boolean = false
            try {
                Updater.githubRedirect("http://github.com/x", 200, null)
            } catch (e: Exception) {
                rejectedHttp = true
            }
            try {
                Updater.githubRedirect("https://evil.example.com/x", 200, null)
            } catch (e: Exception) {
                rejectedHost = true
            }
            check("updater-https-only", rejectedHttp)
            check("updater-host-allowlist", rejectedHost)
            (System.out)!!.println((((("V222: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
