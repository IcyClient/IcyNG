package com.ali.icyng

open class V257Test {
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
        internal @JvmStatic fun aether(proto: String?): Profile? {
            var p: Profile? = Profile()
            (p)!!.protocol = "aether"
            ((p)!!.params)!!.put("protocol", proto)
            return p
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // No auto-scan: empty endpoint needs manual scan, even
            // with scan=turbo or a forged imported scan_fresh=1.
            var empty: Profile? = aether("wg")
            check("empty-endpoint-needs-manual", AetherEngine.needsManualScan(empty))
            ((empty)!!.params)!!.put("scan", "turbo")
            ((empty)!!.params)!!.put("scan_fresh", "1")
            check("turbo-and-forged-scan-fresh-still-manual", AetherEngine.needsManualScan(empty))
            (empty)!!.manualScan = true
            check("manual-scan-transient-allowed", !(AetherEngine.needsManualScan(empty)))
            (empty)!!.manualScan = false
            ((empty)!!.params)!!.put("peer", "192.0.2.1:2408")
            check("saved-endpoint-connects", !(AetherEngine.needsManualScan(empty)))
            // Two-hop partial endpoint must not auto-scan the rest.
            var wiw: Profile? = aether("wiw")
            ((wiw)!!.params)!!.put("outer_hop", "192.0.2.1:2408")
            check("wiw-one-hop-needs-manual", AetherEngine.needsManualScan(wiw))
            ((wiw)!!.params)!!.put("inner_hop", "192.0.2.2:2408")
            check("wiw-both-hops-connect", !(AetherEngine.needsManualScan(wiw)))
            var gool: Profile? = aether("gool")
            ((gool)!!.params)!!.put("peer", "192.0.2.1:443")
            check("gool-outer-only-connects", !(AetherEngine.needsManualScan(gool)))
            ((gool)!!.params)!!.put("gool_peer", "192.0.2.2:2408")
            check("gool-both-connect", !(AetherEngine.needsManualScan(gool)))
            var main: String? = read("MainActivity.kt")
            // scan_fresh may only appear in the editor strip
            // list (audit v3.03), never written as a param.
            check("manual-scan-flag-not-param", ((main)!!.contains("(tmp)!!.manualScan = true") && !((main)!!.contains("put(\"scan_fresh\"")) && !((main)!!.contains("\"scan_fresh\", \"1\""))))
            check("engine-ignores-scan-fresh-param", !((read("AetherEngine.kt"))!!.contains("p.param(\"scan_fresh\")")))
            // Subscription filter emptying a valid body keeps owned.
            var sub: Subscription? = Subscription("https://example.com/sub")
            (sub)!!.filterInclude = "nomatch-xyz"
            var owned: Profile? = Profile()
            (owned)!!.protocol = "vless"
            (owned)!!.address = "a.example"
            (owned)!!.port = 443
            (owned)!!.credential = "u1"
            (owned)!!.subscriptionId = (sub)!!.id
            (owned)!!.manual = false
            (owned)!!.refreshId()
            var fresh: Profile? = Profile()
            (fresh)!!.protocol = "vless"
            (fresh)!!.address = "b.example"
            (fresh)!!.port = 443
            (fresh)!!.credential = "u2"
            (fresh)!!.name = "node-b"
            (fresh)!!.refreshId()
            var cur: MutableList<Profile?>? = java.util.ArrayList<Profile?>()
            (cur)!!.add(owned)
            var fr: MutableList<Profile?>? = java.util.ArrayList<Profile?>()
            (fr)!!.add(fresh)
            var mr: Subscription.MergeResult? = Subscription.merge(cur, sub, fr, "")
            check("filter-emptied-flagged", (mr)!!.filterEmptied)
            check("filter-emptied-keeps-owned", (((((mr)!!.profiles)!!.size == 1) && ((((mr)!!.profiles)!!.`get`(0))!!.id)!!.equals((owned)!!.id)) && ((mr)!!.removed == 0)))
            check("ua-current-version", (Subscription.DEFAULT_USER_AGENT)!!.startsWith("IcyNG/"))
            // Updater pre-release ordering + atom max + asset tag.
            check("beta10-after-beta2", (Updater.compareVersions("v2.57-beta10", "v2.57-beta2") > 0))
            check("alpha-before-beta", (Updater.compareVersions("v2.57-alpha", "v2.57-beta1") < 0))
            check("release-after-beta", (Updater.compareVersions("v2.57", "v2.57-beta10") > 0))
            var atom: String? = (((("<feed>" + "<entry><link href=\"https://github.com/IcyClient/IcyNG/releases/tag/v2.55-beta1\"/></entry>") + "<entry><link href=\"https://github.com/IcyClient/IcyNG/releases/tag/v2.57-beta2\"/></entry>") + "<entry><link href=\"https://github.com/IcyClient/IcyNG/releases/tag/v2.56\"/></entry>") + "</feed>")
            check("atom-highest-version", (Updater.tagFromAtom(atom))!!.equals("v2.57-beta2"))
            var html: String? = ("<a href=\"/IcyClient/IcyNG/releases/download/v2.56/IcyNG-v2.56.apk\">x</a>" + "<a href=\"/IcyClient/IcyNG/releases/download/v2.57/IcyNG-v2.57.apk\">y</a>")
            var assets: MutableList<Updater.Asset?>? = Updater.parseExpandedAssets(html, "v2.57")
            check("assets-only-this-tag", (((assets)!!.size == 1) && (((assets)!!.`get`(0))!!.name)!!.equals("IcyNG-v2.57.apk")))
            check("update-dialog-notify-only", (main)!!.contains("openUpdateReleasePage"))
            check("assets-http-error-honest", (read("Updater.kt"))!!.contains("(head)!!.status != 200"))
            // Exit display complete, no dangling comma.
            check("exit-city-only", (ExitInfo.display("192.0.2.9", "Tehran", ""))!!.equals("192.0.2.9 (Tehran)"))
            check("exit-city-country", (ExitInfo.display("192.0.2.9", "Tehran", "IR"))!!.equals("192.0.2.9 (Tehran, IR)"))
            check("exit-ip-only", (ExitInfo.display("192.0.2.9", "", ""))!!.equals("192.0.2.9"))
            check("widget-no-exit-line", !((read("IcyWidgetProvider.kt"))!!.contains("ExitInfo.display")))
            // Sink stop aborts instead of draining (chunked+plain).
            check("sink-stopped-type", (Health.SinkStopped() is java.io.IOException))
            var health: String? = read("Health.kt")
            check("sink-abort-not-drain", ((health)!!.contains("throw Health.SinkStopped()") && !((health)!!.contains("go = false"))))
            check("redirect-body-skipped", (health)!!.contains("((status >= 300) && (status < 400))"))
            check("download-sinkstopped-cleanup", (read("Updater.kt"))!!.contains("catch (e: Health.SinkStopped)"))
            // Subscription validated before persisting; backup
            // cancel drops envelope; notif permission asked once.
            check("sub-validate-before-upsert", (((main)!!.indexOf("Subscription.validateUrl((target)!!.url") >= 0) && ((main)!!.indexOf("Subscription.validateUrl((target)!!.url") < (main)!!.indexOf("upsertSubscription(target)"))))
            check("backup-cancel-no-clipboard", (main)!!.contains("backup_cancelled"))
            check("notif-perm-once", (main)!!.contains("notifPermAsked"))
            check("stations-count-honest", (main)!!.contains("fmtNum(((merged)!!.added).toLong())"))
            var forgedList: MutableList<Profile?>? = Profile.parseImport("aether://example.com?protocol=masque&scan_fresh=1")
            check("scan-fresh-stripped-on-import", ((forgedList)!!.isEmpty() || !((((forgedList)!!.`get`(0))!!.params)!!.containsKey("scan_fresh"))))
            var share: Profile? = aether("masque")
            (share)!!.address = "example.com"
            (share)!!.port = 443
            ((share)!!.params)!!.put("scan_fresh", "1")
            check("scan-fresh-not-shared", !(((share)!!.toLink())!!.contains("scan_fresh")))
            check("no-endpoint-needs-manual-scan", AetherEngine.needsManualScan(aether("masque")))
            check("editor-peer-not-hidden", ((read("AetherEditor.kt"))!!.contains("\"peer\",\n                \"scan_fresh\"") || (read("AetherEditor.kt"))!!.contains("isScanFreshKey")))
            check("never-auto-disconnect", (((Health.decide(1000, 0, true) == Health.Decision.RECONNECT_SAME) && (Health.watchdogAction(false, false, 9, true) == Health.WatchdogAction.RESTART)) && (Health.watchdogAction(false, false, 9, false) == Health.WatchdogAction.STOP_ERROR)))
            check("scan-probe-fast", ((AetherEngine.ScanSession.PROBE_INTERVAL_MS == (25).toLong()) && (AetherEngine.ScanSession.backoffMs(9) <= (200).toLong())))
            var svc2: String? = read("IcyVpnService.kt")
            check("notif-trying-vs-connected", ((((svc2)!!.contains("notif_connecting_title") && (svc2)!!.contains("notif_connected_title")) && (svc2)!!.contains("notif_proxy")) && (svc2)!!.contains("notif_direct")))
            (System.out)!!.println((((("V257Test: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
