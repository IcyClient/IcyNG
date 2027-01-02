package com.ali.icyng

/** QA vc30700 guards: defects found in the vc30700 chunk /
 *  still-open P0 slice, fixed on the qa-fixed merge. */
object V307QaTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun vless(host: String, name: String): Profile {
        return Profile.parse(
            "vless://11111111-2222-3333-4444-555555555555@" + host
                + ":443?security=tls&sni=" + host + "#" + name)!!
    }
    private fun owned(sub: Subscription, n: Int): ArrayList<Profile?> {
        var out = ArrayList<Profile?>()
        for (i in 0 until n) {
            var p = vless("h$i.example.com", "p$i")
            p.subscriptionId = sub.id; p.manual = false
            out.add(p)
        }
        return out
    }
    @JvmStatic fun main(a: Array<String?>?) {
        // Shrink guard counts effective body: 10 owned, fresh =
        // 1 real + 9 duplicates of it must still guard.
        var sub = Subscription("https://sub.example.com/link")
        var dupFresh = ArrayList<Profile?>()
        for (i in 0 until 10) dupFresh.add(vless("h0.example.com", "d$i"))
        var r1 = Subscription.merge(owned(sub, 10), sub, dupFresh, "")!!
        check("v307qa shrink duplicate padding guarded", r1.shrinkGuarded)
        check("v307qa shrink duplicate keeps owned", r1.profiles!!.size >= 10)
        // Collision padding: fresh ids colliding with manual
        // profiles are dropped below, so they must not count.
        var cur2 = owned(sub, 10)
        var collFresh = ArrayList<Profile?>()
        collFresh.add(vless("h0.example.com", "real"))
        for (i in 0 until 9) {
            var man = vless("m$i.example.com", "man$i")
            man.manual = true; cur2.add(man)
            collFresh.add(vless("m$i.example.com", "coll$i"))
        }
        var r2 = Subscription.merge(cur2, sub, collFresh, "")!!
        check("v307qa shrink collision padding guarded", r2.shrinkGuarded)
        // Legit gradual deletion 8 of 10 still works.
        var legit = ArrayList<Profile?>()
        for (i in 0 until 8) legit.add(vless("h$i.example.com", "p$i"))
        var r3 = Subscription.merge(owned(sub, 10), sub, legit, "")!!
        check("v307qa shrink legit 8of10 not guarded", !r3.shrinkGuarded)
        check("v307qa shrink legit removes 2", r3.removed == 2)
        // Generic parser: case-variant keys in a stored/backup
        // blob must parse (no whole-blob loss); custom-config
        // guard still rejects case variants targetedly.
        var blob = MiniJson.parseObject(
            "{\"headers\":{\"Host\":\"a\",\"host\":\"b\"}}")!!
        check("v307qa case-variant blob parses", blob.containsKey("headers"))
        var customThrew = false
        try {
            var p = vless("c.example.com", "c")
            p.params!!["rawConfig"] =
                "{\"outbounds\":[{\"Protocol\":\"freedom\",\"protocol\":\"socks\"}]}"
            XrayConfig.buildCustom(p, XrayConfig.Options(), false)
        } catch (e: Exception) { customThrew = true }
        check("v307qa custom case-variant rejected", customThrew)
        // Theme: unknown stale theme must not mask valid themeId.
        check("v307qa unknown theme falls to themeId",
            Theme.resolveId307("nope", "violet") == "violet")
        check("v307qa both unknown blue",
            Theme.resolveId307("nope", "alsono") == "blue")
        // Detour-only params: no "?&detour_broken" malformed link.
        var ae = Profile.parseImport(
            "aether://example.com?detour_protocol=vless#t")!![0]!!
        var link = ae.toLink() ?: ""
        check("v307qa detour link well-formed",
            link.contains("detour_broken=1") && !link.contains("?&"))
        // Source guards: consent cleared on cleanup/sub-delete/
        // auto-delete, notification uses the one resolver, EXIF
        // flips handled, import preview names sanitized.
        var main = java.io.File(
            "app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
        check("v307qa consent cleanup sites",
            main.split("removedConsentIds").size >= 7)
        check("v307qa consent auto-delete site",
            main.contains("autoRemovedIds"))
        check("v307qa preview name sanitized",
            main.contains("isISOControl"))
        var svc = java.io.File(
            "app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
        check("v307qa notification theme resolver",
            svc.contains("resolveId307"))
        var qr = java.io.File(
            "app/src/main/java/com/ali/icyng/QrScanActivity.kt").readText()
        check("v307qa exif flip handled",
            qr.contains("ORIENTATION_FLIP_HORIZONTAL")
                && qr.contains("ORIENTATION_TRANSPOSE"))
        println("V307QaTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
