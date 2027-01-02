package com.ali.icyng

import java.util.*

open class V270Test {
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
        internal @JvmStatic fun vless(host: String?, name: String?): Profile? {
            var p: Profile? = Profile.parse(((("vless://11111111-2222-3333-4444-555555555555@" + host) + ":443?security=tls#") + name))
            return p
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // --- Subscription update clears ping: full mechanism ---
            var sub: Subscription? = Subscription("https://sub.example.com/link")
            var other: Subscription? = Subscription("https://other.example.com/link")
            var survivorOld: Profile? = vless("survivor.example.com", "old")
            (survivorOld)!!.subscriptionId = (sub)!!.id
            (survivorOld)!!.manual = false
            (survivorOld)!!.pingMs = (42).toLong()
            (survivorOld)!!.tcpPingMs = (21).toLong()
            (survivorOld)!!.lastPingKind = "real"
            var selectedOld: Profile? = vless("selected.example.com", "sel")
            (selectedOld)!!.subscriptionId = (sub)!!.id
            (selectedOld)!!.manual = false
            (selectedOld)!!.pingMs = (99).toLong()
            (selectedOld)!!.tcpPingMs = (55).toLong()
            (selectedOld)!!.lastPingKind = "tcp"
            var manual: Profile? = vless("manual.example.com", "man")
            (manual)!!.manual = true
            (manual)!!.pingMs = (77).toLong()
            (manual)!!.tcpPingMs = (33).toLong()
            (manual)!!.lastPingKind = "real"
            var otherOld: Profile? = vless("other.example.com", "oth")
            (otherOld)!!.subscriptionId = (other)!!.id
            (otherOld)!!.manual = false
            (otherOld)!!.pingMs = (66).toLong()
            (otherOld)!!.tcpPingMs = (44).toLong()
            (otherOld)!!.lastPingKind = "real"
            // Fresh body: survivor + a NEW profile whose object carries a
            // ping (must never be shown as measured here).
            var survivorNew: Profile? = vless("survivor.example.com", "new")
            var addedNew: Profile? = vless("added.example.com", "added")
            (addedNew)!!.pingMs = (123).toLong()
            (addedNew)!!.tcpPingMs = (45).toLong()
            (addedNew)!!.lastPingKind = "real"
            var epoch0: Long = (Health.PING_EPOCH)!!.`get`()
            var mr: Subscription.MergeResult? = Subscription.merge(ArrayList<Profile?>(java.util.Arrays.asList(survivorOld, selectedOld, manual, otherOld)), sub, ArrayList<Profile?>(java.util.Arrays.asList(survivorNew, addedNew)), (selectedOld)!!.id, false)
            var survivor: Profile? = null
            var selected: Profile? = null
            var added: Profile? = null
            var man: Profile? = null
            var oth: Profile? = null
            __loop1@ for (p in ((mr)!!.profiles)!!) {
                if (((p)!!.id)!!.equals((survivorOld)!!.id)) {
                    survivor = p
                }
                if (((p)!!.id)!!.equals((selectedOld)!!.id)) {
                    selected = p
                }
                if (((p)!!.id)!!.equals((addedNew)!!.id)) {
                    added = p
                }
                if (((p)!!.id)!!.equals((manual)!!.id)) {
                    man = p
                }
                if (((p)!!.id)!!.equals((otherOld)!!.id)) {
                    oth = p
                }
            }
            check("sub-survivor-ping-cleared", ((((survivor != null) && ((survivor)!!.pingMs == (-(2)).toLong())) && ((survivor)!!.tcpPingMs == (-(2)).toLong())) && ((survivor)!!.lastPingKind)!!.isEmpty()))
            check("sub-selected-missing-ping-cleared", ((((selected != null) && ((selected)!!.pingMs == (-(2)).toLong())) && ((selected)!!.tcpPingMs == (-(2)).toLong())) && ((selected)!!.lastPingKind)!!.isEmpty()))
            check("sub-added-ping-cleared", ((((added != null) && ((added)!!.pingMs == (-(2)).toLong())) && ((added)!!.tcpPingMs == (-(2)).toLong())) && ((added)!!.lastPingKind)!!.isEmpty()))
            check("sub-manual-ping-kept", (((man != null) && ((man)!!.pingMs == (77).toLong())) && ((man)!!.tcpPingMs == (33).toLong())))
            check("sub-other-ping-kept", (((oth != null) && ((oth)!!.pingMs == (66).toLong())) && ((oth)!!.tcpPingMs == (44).toLong())))
            check("sub-epoch-bumped", ((((Health.PING_EPOCH)!!.`get`() > epoch0) && Health.pingResultStale(epoch0)) && !(Health.pingResultStale((Health.PING_EPOCH)!!.`get`()))))
            // keepMissing (truncated/filter-emptied) also clears.
            var keptOld: Profile? = vless("kept.example.com", "kept")
            (keptOld)!!.subscriptionId = (sub)!!.id
            (keptOld)!!.manual = false
            (keptOld)!!.pingMs = (88).toLong()
            (keptOld)!!.tcpPingMs = (22).toLong()
            (keptOld)!!.lastPingKind = "real"
            var mr2: Subscription.MergeResult? = Subscription.merge(ArrayList<Profile?>(java.util.Arrays.asList(keptOld)), sub, ArrayList<Profile?>(), "", true)
            check("sub-keepmissing-ping-cleared", ((((((mr2)!!.profiles)!!.size == 1) && ((((mr2)!!.profiles)!!.`get`(0))!!.pingMs == (-(2)).toLong())) && ((((mr2)!!.profiles)!!.`get`(0))!!.tcpPingMs == (-(2)).toLong())) && ((((mr2)!!.profiles)!!.`get`(0))!!.lastPingKind)!!.isEmpty()))
            // --- Feedback: redact before truncate ---
            var body: StringBuilder? = StringBuilder()
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 3990)) {
                (body)!!.append('x')
                i____loop2++
            }
            var key: String? = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr"
            // 44
            ((body)!!.append(' '))!!.append(key)
            var rep: String? = Feedback.buildReport("t", (body)!!.toString(), "2.70", "14", "arm64", "idle", "", false)
            check("feedback-boundary-key-not-leaked", !((rep)!!.contains(((key)!!.substring(0, 20))!!)))
            // --- Geo sums: exact basename, bare hash only when sole line ---
            var h1: String? = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            var h2: String? = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            check("geo-exact-basename", (GeoUpdate.publishedShaFromText((((h1 + "  xgeoip.dat\n") + h2) + "  geoip.dat\n"), "geoip.dat"))!!.equals(h2))
            check("geo-path-basename", (GeoUpdate.publishedShaFromText((h1 + "  *./geoip.dat\n"), "geoip.dat"))!!.equals(h1))
            check("geo-single-bare-hash", (GeoUpdate.publishedShaFromText((h1 + "\n"), "geoip.dat"))!!.equals(h1))
            var threw: Boolean = false
            try {
                GeoUpdate.publishedShaFromText((((h1 + "\n") + h2) + "  geosite.dat\n"), "geoip.dat")
            } catch (e: Exception) {
                threw = true
            }
            check("geo-bare-hash-not-in-multiline", threw)
            // --- UA + version unified 2.70/27000 ---
            check("ua-current", (Subscription.DEFAULT_USER_AGENT)!!.startsWith("IcyNG/2."))
            var root: java.nio.`file`.Path? = (java.nio.file.Paths.`get`("."))!!.toAbsolutePath()
            if (!(java.nio.file.Files.exists((root)!!.resolve("NOTICE.md")))) {
                root = java.nio.file.Paths.`get`("/home/hatch/workspace/projects/icyng/source")
            }
            var gradle: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/build.gradle")))!!, charset("UTF-8"))
            check("version-present", ((gradle)!!.contains("versionCode 33000") && (gradle)!!.contains("versionName '3.04'")))
            // --- MainActivity ping-merge atomicity + edit epoch (static) ---
            var main: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/src/main/java/com/ali/icyng/MainActivity.kt")))!!, charset("UTF-8"))
            check("ping-merge-atomic-epoch", ((main)!!.contains("Atomic with the refresh merge (audit v2.70)") && (main)!!.contains("var stale: BooleanArray? = booleanArrayOf(false)")))
            check("free-flush-atomic-epoch", ((main)!!.contains("No match means") && (main)!!.contains("return@__lam159 any")))
            check("sub-edit-epoch-bump", (main)!!.contains("upsertSubscriptionClearingPing313(sub)"))
            // Scan/Psiphon conflict stays explicit, no settled attribution.
            var code: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/src/main/java/com/ali/icyng/AetherEngine.kt")))!!, charset("UTF-8"))
            check("scan-pattng-like", (code)!!.contains("PattNG scan gate"))
            check("psiphon-present-unchanged", (code)!!.contains("libpsiphon.so"))
            (System.out)!!.println((((("V270Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
