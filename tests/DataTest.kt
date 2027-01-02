package com.ali.icyng

import java.util.ArrayList
import java.util.Arrays
import java.util.HashMap

/** Synthetic-only data layer tests: subscriptions, merge, migration, HWID. */
open class DataTest {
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
        internal @JvmStatic fun vless(host: String?, name: String?): Profile? {
            return Profile.parse(((((("vless://11111111-2222-3333-4444-555555555555@" + host) + ":443?security=tls&sni=") + host) + "#") + name))
        }
        @JvmStatic fun main(args: Array<String?>?) {
            // Headers: quota/expiry/title/announce/support/interval/quota-period
            var sub: Subscription? = Subscription("https://sub.example.com/link")
            var h: MutableMap<String?, String?>? = HashMap<String?, String?>()
            (h)!!.put("Subscription-Userinfo", "upload=100; download=200; total=1000; expire=1893456000")
            (h)!!.put("Profile-Title", ("base64:" + (java.util.Base64.getEncoder())!!.encodeToString("My Sub".toByteArray(java.nio.charset.StandardCharsets.UTF_8))))
            (h)!!.put("Announce", "Hello users")
            (h)!!.put("Support-Url", "https://support.example.com")
            (h)!!.put("Profile-Update-Interval", "12")
            (h)!!.put("Quota-Period", "monthly")
            (h)!!.put("Device-Limit", "3")
            (sub)!!.applyHeaders(h)
            check("userinfo quota", (((sub)!!.usedBytes() == (300).toLong()) && ((sub)!!.remainingBytes() == (700).toLong())))
            check("userinfo expire", ((((sub)!!.expireAtSec == 1893456000L) && !((sub)!!.isExpired(1700000000L))) && (sub)!!.isExpired(2000000000L)))
            check("profile-title base64", "My Sub".equals((sub)!!.title))
            check("announce/support/interval", (("Hello users".equals((sub)!!.announce) && ((sub)!!.supportUrl)!!.contains("support")) && ((sub)!!.updateIntervalHours == (12).toLong())))
            check("quota period + device limit", ("monthly".equals((sub)!!.quotaPeriod) && ((sub)!!.deviceLimit == 3)))
            // Due logic
            var now: Long = 1700000000000L
            (sub)!!.lastUpdatedAt = (now - (13 * 3600000L))
            check("due after interval", (sub)!!.isDue(now))
            (sub)!!.lastUpdatedAt = (now - 3600000L)
            check("not due before interval", !((sub)!!.isDue(now)))
            (sub)!!.autoUpdate = false
            check("auto off never due", !((sub)!!.isDue((now + 999999999L))))
            (sub)!!.autoUpdate = true
            var s2: Subscription? = Subscription("https://other.example.com/x")
            // Non-destructive merge: manual/selected/other-sub survive
            var manual: Profile? = vless("manual.example.com", "manual")
            (manual)!!.manual = true
            var selectedP: Profile? = vless("selected.example.com", "selected")
            (selectedP)!!.subscriptionId = (sub)!!.id
            (selectedP)!!.manual = false
            var stale: Profile? = vless("stale.example.com", "stale")
            (stale)!!.subscriptionId = (sub)!!.id
            (stale)!!.manual = false
            var otherSub: Profile? = vless("other.example.com", "other")
            (otherSub)!!.subscriptionId = (s2)!!.id
            (otherSub)!!.manual = false
            var survivorOld: Profile? = vless("survivor.example.com", "old-name")
            (survivorOld)!!.subscriptionId = (sub)!!.id
            (survivorOld)!!.manual = false
            (survivorOld)!!.pingMs = (42).toLong()
            var current: MutableList<Profile?>? = ArrayList<Profile?>(java.util.Arrays.asList(manual, selectedP, stale, otherSub, survivorOld))
            var survivorNew: Profile? = vless("survivor.example.com", "new-name")
            var fresh1: Profile? = vless("fresh.example.com", "fresh")
            var freshDup: Profile? = vless("fresh.example.com", "fresh-dup")
            var merged: Subscription.MergeResult? = Subscription.merge(current, sub, java.util.Arrays.asList(survivorNew, fresh1, freshDup), (selectedP)!!.id)
            check("merge manual survives", contains(((merged)!!.profiles)!!, (manual)!!.id))
            check("merge selected survives", (contains(((merged)!!.profiles)!!, (selectedP)!!.id) && ((merged)!!.selectedId)!!.equals((selectedP)!!.id)))
            check("merge other sub survives", contains(((merged)!!.profiles)!!, (otherSub)!!.id))
            // Reaudit 26 small-set shrink guard: owned =
            // {selected, stale, survivor}, fresh retains only
            // survivor, so 2 of 3 owned identities are missing
            // from the body. That is guarded even for a small
            // set: stale is kept, nothing is removed.
            check("merge small-set shrink guarded keeps stale", ((contains(((merged)!!.profiles)!!, (stale)!!.id)) && ((merged)!!.removed == 0) && (merged)!!.shrinkGuarded))
            check("merge fresh added once", (((merged)!!.added == 1) && ((merged)!!.duplicates == 1)))
            var survivor: Profile? = find((merged)!!.profiles, (survivorOld)!!.id)
            check("merge survivor ping cleared, adopts name", (((survivor != null) && ((survivor)!!.pingMs == (-(2)).toLong())) && "new-name".equals((survivor)!!.name)))
            // Unguarded twin of the same shape: fresh retains
            // selected + survivor (only stale, 1 of 3, missing),
            // so the stale profile really is removed.
            var manual2: Profile? = vless("manual.example.com", "manual")
            (manual2)!!.manual = true
            var selected2: Profile? = vless("selected.example.com", "selected")
            (selected2)!!.subscriptionId = (sub)!!.id
            (selected2)!!.manual = false
            var stale2: Profile? = vless("stale.example.com", "stale")
            (stale2)!!.subscriptionId = (sub)!!.id
            (stale2)!!.manual = false
            var survivorOld2: Profile? = vless("survivor.example.com", "old-name")
            (survivorOld2)!!.subscriptionId = (sub)!!.id
            (survivorOld2)!!.manual = false
            var current2: MutableList<Profile?>? = ArrayList<Profile?>(java.util.Arrays.asList(manual2, selected2, stale2, survivorOld2))
            var merged2: Subscription.MergeResult? = Subscription.merge(current2, sub, java.util.Arrays.asList(vless("selected.example.com", "selected"), vless("survivor.example.com", "new-name"), vless("fresh.example.com", "fresh")), (selected2)!!.id)
            check("merge stale removed", (!(contains(((merged2)!!.profiles)!!, (stale2)!!.id)) && ((merged2)!!.removed == 1) && !((merged2)!!.shrinkGuarded) && ((merged2)!!.added == 1)))
            // Dedupe + cleanup preview
            var dupes: MutableList<Profile?>? = ArrayList<Profile?>(java.util.Arrays.asList(vless("dup.example.com", "a"), vless("dup.example.com", "b")))
            check("dedupe by canonical id", ((Subscription.dedupe(dupes))!!.size == 1))
            var orphan: Profile? = vless("orphan.example.com", "orphan")
            (orphan)!!.subscriptionId = "s-gone"
            (orphan)!!.manual = false
            var cleanup: MutableList<Profile?>? = Subscription.cleanupCandidates(java.util.Arrays.asList(orphan, manual), java.util.Arrays.asList(sub), (manual)!!.id)
            check("cleanup orphan only", (((cleanup)!!.size == 1) && ((cleanup)!!.`get`(0) == orphan)))
            // URL validation + caps
            check("validate https ok", (Subscription.validateUrl("https://example.com/sub"))!!.isEmpty())
            check("validate file rejected", !((Subscription.validateUrl("file:///etc/passwd"))!!.isEmpty()))
            check("http flagged", Subscription("http://example.com/sub").isHttp())
            // Store codec round-trip (profiles/subs/rules/per-app)
            var d: StoreData.Data? = StoreData.Data()
            var p1: Profile? = vless("codec.example.com", "codec")
            (p1)!!.pingMs = (77).toLong()
            ((d)!!.profiles)!!.add(p1)
            ((d)!!.subscriptions)!!.add(sub)
            var rule: Routing.Rule? = Routing.Rule("mine", Routing.ACTION_DIRECT)
            ((rule)!!.domains)!!.add("domain:example.org")
            ((d)!!.rules)!!.add(rule)
            ((d)!!.perApp)!!.mode = Routing.PER_APP_DISALLOW
            (((d)!!.perApp)!!.packages)!!.add("com.example.app")
            var back: StoreData.Data? = StoreData.decode(StoreData.encode(d))
            check("codec profiles", (((((back)!!.profiles)!!.size == 1) && ((((back)!!.profiles)!!.`get`(0))!!.pingMs == (77).toLong())) && ((((back)!!.profiles)!!.`get`(0))!!.id)!!.equals((p1)!!.id)))
            check("codec subs", ((((back)!!.subscriptions)!!.size == 1) && "monthly".equals((((back)!!.subscriptions)!!.`get`(0))!!.quotaPeriod)))
            check("codec rules/perapp", (((((back)!!.rules)!!.size == 1) && (Routing.PER_APP_DISALLOW)!!.equals(((back)!!.perApp)!!.mode)) && (((back)!!.perApp)!!.packages)!!.contains("com.example.app")))
            var encoded: String? = StoreData.encode(d)
            check("codec drops deleted keys", (((!((encoded)!!.contains("pinned")) && !((encoded)!!.contains("protected"))) && !((encoded)!!.contains("hwid"))) && !((encoded)!!.contains("lanPass"))))
            // v1.1 migration: profiles + single sub + selected mapping
            var link1: String? = "vless://11111111-2222-3333-4444-555555555555@a.example.com:8443?security=tls#one"
            var link2: String? = "hysteria2://auth@b.example.com:8446?sni=b.example.com#two"
            var legacyJson: String? = ((((("[{\"link\":\"" + link1) + "\",\"sub\":\"https://sub.example.com/link\",\"ping\":55},") + "{\"link\":\"") + link2) + "\",\"sub\":\"https://sub.example.com/link\",\"ping\":-1}]")
            var legacySelected: String? = (java.lang.String.valueOf(java.lang.Integer.toHexString((link2)!!.hashCode())) + "-8446")
            var migrated: StoreData.Data? = StoreData.migrateLegacy(legacyJson, "https://sub.example.com/link", legacySelected)
            check("migration profiles preserved", (((migrated)!!.profiles)!!.size == 2))
            check("migration sub created", (((migrated)!!.subscriptions)!!.size == 1))
            check("migration ping preserved", ((((migrated)!!.profiles)!!.`get`(0))!!.pingMs == (55).toLong()))
            check("migration selected mapped", ((migrated)!!.selectedId)!!.equals((((migrated)!!.profiles)!!.`get`(1))!!.id))
            check("migration ownership", (((((migrated)!!.profiles)!!.`get`(0))!!.subscriptionId)!!.equals((((migrated)!!.subscriptions)!!.`get`(0))!!.id) && !((((migrated)!!.profiles)!!.`get`(0))!!.manual)))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
        internal @JvmStatic fun contains(list: MutableList<Profile?>?, id: String?): Boolean {
            return (find(list, id) != null)
        }
        internal @JvmStatic fun find(list: MutableList<Profile?>?, id: String?): Profile? {
            __loop1@ for (p in (list)!!) {
                if (((p)!!.id)!!.equals(id)) {
                    return p
                }
            }
            return null
        }
    }
}
