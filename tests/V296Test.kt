package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths
import java.util.regex.Pattern

/** v2.96: world languages + phone default, KCP finalmask,
 *  Reality transport, XHTTP sessionID keys, fm/grpc-mode,
 *  FQDN/VMess host, probe mux, pending-update expiry. */
object V296Test {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    private fun parseStrings(path: String): Map<String, String> {
        val xml = read(path)
        val out = LinkedHashMap<String, String>()
        val m = Pattern.compile("<string name=\"([^\"]+)\">(.*?)</string>",
            Pattern.DOTALL).matcher(xml)
        while (m.find()) out[m.group(1)] = m.group(2)
        return out
    }
    private fun specs(s: String): String {
        // Multiset: placeholder order may follow target grammar.
        val m = Pattern.compile("%\\d+\\\$[sd]").matcher(s)
        val found = ArrayList<String>()
        while (m.find()) found.add(m.group())
        found.sort()
        return found.joinToString(" ")
    }

    @JvmStatic fun main(a: Array<String?>?) {
        val gradle = read("app/build.gradle")
        check("version-29600", gradle.contains("versionCode 33000")
            && gradle.contains("versionName '3.04'"))

        // World languages: complete parity for every shipped locale.
        val en = parseStrings("app/src/main/res/values/strings.xml")
        check("en-1006", en.size == 1006)
        for (code in L10n.SUPPORTED) {
            if (code == "en") continue
            val dir = when (code) { "zh-TW" -> "values-zh-rTW"; "zh-CN" -> "values-zh-rCN"; else -> "values-$code" }
            val loc = parseStrings("app/src/main/res/$dir/strings.xml")
            var ok = loc.keys == en.keys
            if (ok) for (k in en.keys) {
                if (specs(en[k]!!) != specs(loc[k] ?: "")) { ok = false; break }
                if ((loc[k] ?: "").trim().isEmpty()) { ok = false; break }
            }
            check("strings-$code-complete", ok && loc.size == 1006)
        }
        check("supported-5", L10n.SUPPORTED.size == 5)

        // Phone default: whole LocaleList, region variants, fallback.
        check("resolve-region", L10n.resolve("system", "pt-BR") == "en"
            && L10n.resolve("system", "zh-Hans-CN") == "en"
            && L10n.resolve("system", "fa-IR") == "fa"
            && L10n.resolve("system", "ar-EG") == "ar")
        check("resolve-list-walk",
            L10n.resolveList("system", listOf("it-IT", "de-DE")) == "en"
            && L10n.resolveList("system", listOf("nl", "sv")) == "en"
            && L10n.resolveList(null, listOf("ur-PK")) == "en")
        check("resolve-explicit-preserved",
            L10n.resolve("ru", "fa-IR") == "ru"
            && L10n.resolve("xx", "tr-TR") == "tr")
        check("rtl-set", L10n.isRtlCode("fa") && L10n.isRtlCode("ar")
            && L10n.isRtlCode("ur") && !L10n.isRtlCode("ru")
            && !L10n.isRtlCode("en"))
        val l10n = read("app/src/main/java/com/ali/icyng/L10n.kt")
        check("l10n-localelist", l10n.contains("systemLanguages()")
            && l10n.contains("getString(PREF_KEY, SYSTEM)"))
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("language-picker-all", main.contains("for (code in L10n.SUPPORTED)"))

        // Reality transport gate.
        val rw = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&type=ws#x")
        check("reality-ws-unsupported", rw != null
            && rw.connectability() == "unsupported:reality-transport")
        val rg = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&type=grpc#x")
        check("reality-grpc-ok", rg != null
            && rg.connectability() != "unsupported:reality-transport")

        // KCP seed/header -> finalmask mkcp-legacy, mtu/tti clamp.
        val kcp = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?type=kcp&seed=myseed&headerType=srtp#x")
        check("kcp-parses", kcp != null)
        if (kcp != null) {
            kcp.params!!["mtu"] = "10"; kcp.params!!["tti"] = "5"
            val cfg = XrayConfig.build(kcp, XrayConfig.Options())!!
            check("kcp-mkcp-legacy", cfg.contains("mkcp-legacy")
                && cfg.contains("myseed") && cfg.contains("srtp")
                && !cfg.contains("\"kcpSettings\":{\"seed\""))
            check("kcp-mtu-tti-clamp", cfg.contains("\"mtu\":21")
                && cfg.contains("\"tti\":10"))
        }

        // XHTTP sessionID keys + integer-only.
        val extra = XrayConfig.validatedXhttpExtra(
            "{\"sessionPlacement\":\"header\",\"sessionKey\":\"x-id\",\"sessionIDLength\":16,\"scMaxBufferedPosts\":30}")!!
        check("xhttp-sessionid-rename", extra.contains("sessionIDPlacement")
            && extra.contains("sessionIDKey")
            && !extra.contains("\"sessionPlacement\""))
        var intRejected = false
        try {
            XrayConfig.validatedXhttpExtra("{\"scMaxBufferedPosts\":\"10-30\"}")
        } catch (e: Exception) { intRejected = true }
        check("xhttp-int-only", intRejected)
        var keepAliveRejected = false
        try {
            XrayConfig.validatedXhttpExtra("{\"xmux\":{\"hKeepAlivePeriod\":\"10-30\"}}")
        } catch (e: Exception) { keepAliveRejected = true }
        check("xhttp-keepalive-int", keepAliveRejected)

        // fm alias + grpc mode=multi.
        val fm = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?type=grpc&mode=multi#x")
        check("grpc-mode-multi", fm != null
            && XrayConfig.build(fm, XrayConfig.Options())!!.contains("\"multiMode\":true"))
        val fmp = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443#x")
        if (fmp != null) {
            fmp.params!!["fm"] = "{\"tcp\":[{\"type\":\"fragment\",\"settings\":{\"packets\":\"tlshello\"}}]}"
            check("fm-alias", XrayConfig.build(fmp, XrayConfig.Options())!!
                .contains("finalmask"))
        } else check("fm-alias", false)

        // FQDN trailing dot + VMess broken host.
        val fq = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com.:443?security=tls#x")
        check("fqdn-trailing-dot", fq != null && fq.address == "example.com")
        check("validhost-labels", Profile.validHost("a-b.example.com")
            && !Profile.validHost("bad host!.com")
            && !Profile.validHost("-bad..com"))
        val vmBad = java.util.Base64.getEncoder().encodeToString(
            "{\"v\":\"2\",\"ps\":\"x\",\"add\":\"bad host!\",\"port\":443,\"id\":\"11111111-1111-1111-1111-111111111111\",\"net\":\"tcp\"}"
                .toByteArray(Charsets.UTF_8))
        check("vmess-bad-host-rejected", Profile.parse("vmess://$vmBad") == null)

        // Probe config carries no mux.
        val mp = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#x")
        if (mp != null) {
            mp.params!!["mux"] = "8"
            check("probe-no-mux",
                !XrayConfig.buildProbe(mp, XrayConfig.Options())!!.contains("multiplex"))
            check("connect-keeps-mux",
                XrayConfig.build(mp, XrayConfig.Options())!!.contains("\"multiplex\":{\"maxInnerConns\":8"))
        } else { check("probe-no-mux", false); check("connect-keeps-mux", false) }

        // Notify-only: dead pending-install helper is gone.
        check("pending-expiry-helper-removed", Updater::class.java.methods.none { it.name == "pendingExpiry" })
        check("pending-launched-negative", !main.contains("markPendingLaunched")) // notify-only

        // Private DNS detection in TUN path.
        val svc = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        check("private-dns-warning", svc.contains("isPrivateDnsActive"))

        // Preservation guards from v2.95 stay.
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        check("wipe-guard-kept", store.contains("dataEncBackup")
            && store.contains("wipe-blocked"))

        var javaCount = 0
        Files.walk(Paths.get("app/src")).forEach { if (it.toString().endsWith(".java")) javaCount++ }
        check("kotlin-zero-java", javaCount == 0)


    // ali pc subscription/backup P1/P2 (09368f14)
    run {
        val sub = Subscription(); sub.id = "s1"; sub.url = "https://example.com/sub"
        val cur = ArrayList<Profile?>()
        for (i in 0 until 10) { val pr = Profile.parse("vless://11111111-1111-4111-8111-11111111111" + i + "@h" + i + ".example.com:443#n" + i)!!; pr.subscriptionId = "s1"; pr.manual = false; cur.add(pr) }
        val fresh = ArrayList<Profile?>(); fresh.add(cur[0]!!.copy()); fresh.add(cur[1]!!.copy())
        val mr = Subscription.merge(cur, sub, fresh, cur[0]!!.id, false)!!
        check("shrink guard keeps owned", mr.shrinkGuarded && mr.removed == 0 && mr.profiles!!.size == 10)
        val cur2 = ArrayList<Profile?>(cur)
        val fresh8 = ArrayList<Profile?>(); for (i in 0 until 8) fresh8.add(cur[i]!!.copy())
        val mr2 = Subscription.merge(cur2, sub, fresh8, cur[0]!!.id, false)!!
        check("gradual deletion still works", !mr2.shrinkGuarded && mr2.removed == 2)
        val inv = Profile.parseImportResult("vless://bad\nvless://11111111-1111-4111-8111-111111111111@h.example.com:443#x")!!
        check("invalid counted", inv.invalid >= 1 && inv.profiles!!.size == 1)
        val sub2 = Subscription(); sub2.customHeaders!!.put("Accept-Encoding","br"); sub2.customHeaders!!.put("X-A","1")
        check("accept-encoding custom stripped", !sub2.requestHeaders()!!.keys.any { it.equals("accept-encoding", true) })
        val gz = java.io.ByteArrayOutputStream(); java.util.zip.GZIPOutputStream(gz).use { it.write("hello".toByteArray()) }
        check("gzip decode exact", String(Subscription.decodeContentEncoding(gz.toByteArray(), "gzip")!!) == "hello")
        val df = java.io.ByteArrayOutputStream(); java.util.zip.DeflaterOutputStream(df).use { it.write("world".toByteArray()) }
        check("deflate decode", String(Subscription.decodeContentEncoding(df.toByteArray(), "deflate")!!) == "world")
        var threw = false; try { Subscription.decodeContentEncoding("x".toByteArray(), "br") } catch (e: Exception) { threw = e.message!!.contains("unsupported content-encoding") }
        check("br explicit error", threw)
        val mainAct = java.io.File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
        // v3.03 audit: carried-but-empty section clears,
        // absent section never wipes (applyBackupSections).
        check("restore empty section guard", mainAct.contains("applyBackupSections") && mainAct.contains("absent section never wipes"))
        check("share scan_fresh scrub", mainAct.contains("scrubScanFreshFromLink(Profile.scrubUserAllowFromLink"))
        val fetcher = java.io.File("app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt").readText()
        check("refresh error records", fetcher.contains("partial-shrink-kept") && fetcher.contains("deferred while connecting"))
    }
        println("V296Test passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
