package com.ali.icyng
object V307Test {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        // Lone surrogate in a name must not poison the blob.
        var m = LinkedHashMap<String?, Any?>()
        m["name"] = "cfg\uD83D"
        m["flag"] = "x\uD83C\uDDE9\uD83C\uDDEA"
        var json = MiniJson.stringify(m)!!
        var back = MiniJson.parseObject(json)!!
        check("v307 lone surrogate sanitized roundtrip",
            (back["name"] as String).contains('\uFFFD'))
        check("v307 flag pair preserved",
            back["flag"] == "x\uD83C\uDDE9\uD83C\uDDEA")
        // Cyclic/deep writer fails cleanly.
        var deep = LinkedHashMap<String?, Any?>()
        var cur = deep
        for (i in 0 until 80) {
            var nxt = LinkedHashMap<String?, Any?>()
            cur["n"] = nxt; cur = nxt
        }
        var threw = false
        try { MiniJson.stringify(deep) } catch (e: IllegalArgumentException) { threw = true }
        check("v307 deep writer capped", threw)
        // Theme resolver + widget amoled.
        check("v307 empty theme falls to themeId",
            Theme.resolveId307("", "violet") == "violet")
        check("v307 theme case normalized",
            Theme.resolveId307(" AMOLED ", "blue") == "amoled")
        check("v307 unknown theme blue dynamic",
            Theme.resolveId307("nope", null) == "blue"
                && Theme.dynamicApplies305("nope", true))
        check("v307 widget amoled dark bg in light",
            Theme.widgetDark307("amoled", false)
                && !Theme.widgetDark307("violet", false))
        // Light status contrast >= 4.5 on surface2.
        var lp = Theme.palette("blue", false)!!
        check("v307 light amber contrast", Theme.contrast(lp.amber, lp.surface2) >= 4.5)
        check("v307 light green contrast", Theme.contrast(lp.green, lp.surface2) >= 4.5)
        check("v307 light red contrast", Theme.contrast(lp.red, lp.surface2) >= 4.5)
        // Transparent-background gallery QR decodes.
        var px = QrDecode.encodeQrPixels("vless://test307", 360)
        var transparent = IntArray(px.size) { i ->
            if ((px[i] and 0xFFFFFF) == 0xFFFFFF) 0 else px[i]
        }
        check("v307 transparent qr decodes",
            QrDecode.decodePixels(transparent, 360, 360) == "vless://test307")
        var comp = QrDecode.compositeOverWhite307(
            intArrayOf(0, (0x80 shl 24) or 0x000000))!!
        check("v307 composite white", comp[0] == -1 && comp[1] != 0)
        // qa vc30700 expectation updated with reason: blanket
        // case-folded reject in the generic parser would make a
        // stored/backup blob with legitimate case-variant keys
        // unparseable (whole-blob loss). Parser keeps both keys;
        // XrayConfig.rejectCaseVariantKeys rejects them targetedly
        // on custom configs (guarded in V307QaTest).
        var folded = MiniJson.parseObject(
            "{\"Protocol\":\"tunnel\",\"protocol\":\"socks\"}")!!
        check("v307 case-folded keys kept by parser",
            folded.size == 2)
        // Edited param must appear in generated share/QR link.
        var prof = Profile.parseImport(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443"
            + "?security=tls&sni=old.example.com#t")!![0]!!
        prof.params!!["sni"] = "new.example.com"
        var link307 = Health.shareableLink(prof.rawLink, prof.toLink())!!
        check("v307 edited param in share link",
            link307.contains("new.example.com"))
        // Stored blob with lone surrogate salvages, not empty.
        var salv = MiniJson.parseObject("{\"name\":\"x\uD83D\"}")!!
        check("v307 parser lone surrogate salvage",
            (salv["name"] as String).contains('\uFFFD'))
        // Deleted param must not reappear in exported link.
        var prof2 = Profile.parseImport(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443"
            + "?security=tls&sni=old.example.com&seed=SECRETSEED#t")!![0]!!
        prof2.params!!.remove("seed")
        check("v307 deleted param not exported",
            !(prof2.toLink() ?: "").contains("SECRETSEED"))
        // Aether detour marked broken; redacted config masked.
        var ae = Profile.parseImport(
            "aether://example.com?detour_protocol=vless"
            + "&psiphon_config=SECRETCOOK#t")!![0]!!
        check("v307 aether detour broken marker",
            (ae.toLink() ?: "").contains("detour_broken=1"))
        check("v307 redacted psiphon_config",
            !(ae.redactedLink() ?: "").contains("SECRETCOOK"))
        println("V307Test passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
