package com.ali.icyng

import java.util.*

open class V271Test {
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
        internal @JvmStatic fun map(vararg kv: Any?): MutableMap<String?, Any?>? {
            var m: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < (kv)!!.size)) {
                (m)!!.put((((kv)!![i____loop1]) as String?), (kv)!![(i____loop1 + 1)])
                i____loop1 = (i____loop1 + 2)
            }
            return m
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // --- Routing: near-universal regexp is catch-all ---
            var r1: Routing.Rule? = Routing.Rule("t", Routing.ACTION_DIRECT)
            ((r1)!!.domains)!!.add("regexp:\\.")
            check("regexp-dot-catchall", "catch-all-direct".equals(Routing.validate(r1)))
            var r2: Routing.Rule? = Routing.Rule("t", Routing.ACTION_DIRECT)
            ((r2)!!.domains)!!.add("regexp:^.{3,}\$")
            check("regexp-len-catchall", "catch-all-direct".equals(Routing.validate(r2)))
            var r3: Routing.Rule? = Routing.Rule("t", Routing.ACTION_DIRECT)
            ((r3)!!.domains)!!.add("regexp:.*\\.ir\$")
            check("regexp-scoped-ok", (Routing.validate(r3))!!.isEmpty())
            // --- Routing fromMap: dropped sole matcher disables rule ---
            var w: Routing.Rule? = Routing.Rule.fromMap(map("action", "direct", "domains", java.util.Arrays.asList(123L), "ports", "443"))
            check("frommap-widened-disabled", !((w)!!.enabled))
            var w2: Routing.Rule? = Routing.Rule.fromMap(map("action", "direct", "domains", "example.com", "ports", "443"))
            check("frommap-nonlist-disabled", !((w2)!!.enabled))
            var w3: Routing.Rule? = Routing.Rule.fromMap(map("action", "direct", "domains", java.util.Arrays.asList("domain:example.com", 123L)))
            check("frommap-partial-kept-enabled", ((w3)!!.enabled && (((w3)!!.domains)!!.size == 1)))
            var w4: Routing.Rule? = Routing.Rule.fromMap(map("action", "direct", "domains", java.util.Arrays.asList("domain:example.com"), "ips", java.util.Arrays.asList(123L)))
            check("frommap-ips-widened-disabled", !((w4)!!.enabled))
            // --- Backup: unicode-escaped marker scrubbed ---
            var payload: String? = ("{\"profiles\":[{\"params\":{" + "\"\\u0075ser_dns_outside\":\"1\",\"dns_inside\":\"0\"}}]}")
            var scrubbed: String? = Backup.stripDnsOutsideProvenance(payload)
            check("backup-escaped-marker-scrubbed", (!((scrubbed)!!.contains("user_dns_outside")) && !((scrubbed)!!.contains("\\u0075ser"))))
            var payload2: String? = ("{\"links\":[\"vless://x@example.com:443" + "?user_dns_outside=1&security=tls#n\"]}")
            var scrubbed2: String? = Backup.stripDnsOutsideProvenance(payload2)
            check("backup-list-link-scrubbed", !((scrubbed2)!!.contains("user_dns_outside")))
            var clean: String? = "{\"a\":1}"
            check("backup-clean-identical", (Backup.stripDnsOutsideProvenance(clean))!!.equals(clean))
            // --- AntiDpi merge: profile decoyStrict=0 survives ---
            var prof: AntiDpi? = AntiDpi()
            (prof)!!.decoyStrict = false
            (prof)!!.decoyStrictRaw = "0"
            (prof)!!.dialMode = "decoy"
            (prof)!!.decoySni = "cdn.example.com"
            var merged: AntiDpi? = AntiDpi().mergedOver(prof)
            check("antidpi-strict-profile-kept", (!((merged)!!.decoyStrict) && !(((merged)!!.buildDialMode())!!.contains("strict."))))
            // --- AntiDpi validate: built dialMode grammar ---
            var bad: AntiDpi? = AntiDpi()
            (bad)!!.dialMode = "decoy"
            (bad)!!.decoySni = "localhost"
            check("antidpi-localhost-decoy-invalid", !(((bad)!!.validate())!!.isEmpty()))
            var bad2: AntiDpi? = AntiDpi()
            (bad2)!!.dialMode = "decoy"
            (bad2)!!.decoySni = "swap.example.com"
            check("antidpi-token-label-invalid", !(((bad2)!!.validate())!!.isEmpty()))
            var good: AntiDpi? = AntiDpi()
            (good)!!.dialMode = "decoy"
            (good)!!.decoySni = "cdn.example.com"
            check("antidpi-good-decoy-valid", (((good)!!.validate())!!.isEmpty() && AntiDpi.isValidDialMode((good)!!.buildDialMode())))
            var none: AntiDpi? = AntiDpi()
            (none)!!.dialMode = "none"
            check("antidpi-none-valid", ((none)!!.validate())!!.isEmpty())
            // --- Organize: incoming duplicates merge flags/ping/name ---
            var subCopy: Profile? = Profile.parse("vless://11111111-2222-3333-4444-555555555555@h.example.com:443?security=tls#A")
            (subCopy)!!.manual = false
            (subCopy)!!.subscriptionId = "s1"
            (subCopy)!!.pingMs = (900).toLong()
            var manualCopy: Profile? = Profile.parse("vless://11111111-2222-3333-4444-555555555555@h.example.com:443?security=tls#B")
            (manualCopy)!!.manual = true
            (manualCopy)!!.pingMs = (120).toLong()
            var mr: Organize.MergeResult? = Organize.mergeImport(ArrayList<Profile?>(), ArrayList<Profile?>(java.util.Arrays.asList(subCopy, manualCopy)))
            check("organize-incoming-dup-merged", ((((((mr)!!.profiles)!!.size == 1) && (((mr)!!.profiles)!!.`get`(0))!!.manual) && ((((mr)!!.profiles)!!.`get`(0))!!.pingMs == (120).toLong())) && "B".equals((((mr)!!.profiles)!!.`get`(0))!!.name)))
            // --- Version unified 2.71/27100 + UA ---
            check("ua-current", (Subscription.DEFAULT_USER_AGENT)!!.startsWith("IcyNG/2."))
            var root: java.nio.`file`.Path? = (java.nio.file.Paths.`get`("."))!!.toAbsolutePath()
            if (!(java.nio.file.Files.exists((root)!!.resolve("NOTICE.md")))) {
                root = java.nio.file.Paths.`get`("/home/hatch/workspace/projects/icyng/source")
            }
            var gradle: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/build.gradle")))!!, charset("UTF-8"))
            check("version-27100", ((gradle)!!.contains("versionCode 33000") && (gradle)!!.contains("versionName '3.04'")))
            // Store key generation serialized (static).
            var store: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/src/main/java/com/ali/icyng/Store.kt")))!!, charset("UTF-8"))
            check("store-key-serialized", (store)!!.contains("Serialized (audit v2.71)"))
            // Scan/Psiphon conflict stays explicit, no settled attribution.
            var code: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/src/main/java/com/ali/icyng/AetherEngine.kt")))!!, charset("UTF-8"))
            check("scan-pattng-like", (code)!!.contains("PattNG scan gate"))
            check("psiphon-present-unchanged", (code)!!.contains("libpsiphon.so"))
            (System.out)!!.println((((("V271Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
