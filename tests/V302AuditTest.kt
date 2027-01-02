package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Audit v3.02 (qa-fixed2) guard tests. */
object V302AuditTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        // No unresolved merge markers anywhere in main sources:
        // qa-fixed v3.02 MainActivity did not compile.
        var markers = 0
        Files.walk(Paths.get("app/src/main/java")).forEach { p ->
            if (p.toString().endsWith(".kt")) {
                val t = String(Files.readAllBytes(p), Charsets.UTF_8)
                if (t.contains("|||||||") || t.contains("<<<<<<<") ||
                    t.contains(">>>>>>>")) markers++
            }
        }
        check("no-merge-markers", markers == 0)

        // MiniJson: raw emoji round-trips, lone surrogate rejected,
        // unknown type / null key fail instead of corrupting.
        val emoji = MiniJson.stringify(linkedMapOf<String?, Any?>("name" to "x😀y"))
        check("minijson-emoji-roundtrip",
            (MiniJson.parseObject(emoji)!!["name"] as String) == "x😀y")
        // qa vc30700: lone surrogate salvages to U+FFFD instead
        // of rejecting the whole blob (vc30700 data fix).
        var loneSalvaged = MiniJson.parseObject("{\"a\":\"\uD83D\"}")!!
        check("minijson-lone-surrogate-salvaged",
            (loneSalvaged["a"] as String).contains('\uFFFD'))
        var unknownRejected = false
        try { MiniJson.stringify(linkedMapOf<String?, Any?>("a" to setOf(1))) }
        catch (e: IllegalArgumentException) { unknownRejected = true }
        check("minijson-unknown-type-rejected", unknownRejected)
        var nullKeyRejected = false
        try { MiniJson.stringify(linkedMapOf<String?, Any?>(null to 1L)) }
        catch (e: IllegalArgumentException) { nullKeyRejected = true }
        check("minijson-null-key-rejected", nullKeyRejected)

        // Organize.upsertById: duplicate saved-id before the replace
        // target must not shift the write onto a neighbour / OOB.
        fun prof(id: String?, name: String): Profile {
            val p = Profile(); p.id = id; p.name = name; return p
        }
        val list = mutableListOf<Profile?>(prof("dup", "old-dup"),
            prof("target", "old-target"), prof("keep", "keep"))
        val saved = prof("dup", "new")
        val replaced = Organize.upsertById(list, saved, "target")
        check("upsert-duplicate-before-target",
            replaced && list.size == 2 &&
                list[0]!!.name == "new" && list[1]!!.id == "keep")
        val list2 = mutableListOf<Profile?>(prof(null, "noid"))
        check("remove-by-ids-null-id-safe",
            Organize.removeByIds(list2, mutableSetOf<String?>("x")) == 0)

        // Feedback redaction: space-form password + spaced phone.
        val red = Feedback.sanitize(
            "password hunter2 call +44 20 7946 0958 api_key abcdef123456")
        check("feedback-space-password-phone",
            !red!!.contains("hunter2") && !red!!.contains("7946") &&
                !red!!.contains("abcdef123456"))

        // SOCKS: supplied-but-overlong credentials fail, never
        // silently offer no-auth.
        var socksRejected = false
        try {
            Health.socksHandshake(java.io.ByteArrayInputStream(byteArrayOf()),
                java.io.ByteArrayOutputStream(),
                "u".repeat(300), "p", "example.com", 443)
        } catch (e: java.io.IOException) { socksRejected = true }
        check("socks-overlong-creds-rejected", socksRejected)

        // QR: tiny requested size scales instead of throwing.
        check("qr-tiny-size-scales",
            QrDecode.encodeQrPixels("vless://x", 8).size == 64)

        // ExitInfo: comma city/country names survive.
        val exit = ExitInfo.parse(
            "{\"ip\":\"1.2.3.4\",\"country_code\":\"KR\",\"country_name\":\"Korea, Republic of\",\"city\":\"Washington, D.C.\"}")
        check("exitinfo-comma-names",
            exit!!.city == "Washington, D.C." &&
                exit!!.country == "Korea, Republic of")

        // Source guards for Android-only paths.
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        check("store-recovery-main-absent",
            store.contains("recoveredAbsent") &&
                store.contains("firstDecodable") &&
                store.contains("proxyUserEnc"))
        check("store-no-plaintext-downgrade",
            store.split("dataEncBackup\", null) != null").size - 1 >= 2)
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("import-creds-same-url-only",
            main.contains("curSub)!!.url)!!.equals((sub)!!.url)"))
        check("delete-prunes-consent",
            main.split("allowInsecureKey").size - 1 >= 3)
        check("storage-status-honest",
            main.contains("\"restored-backup\", \"recovered-prev\"") &&
                main.contains("\"wipe-blocked\""))
        var filesApi = 0
        Files.walk(Paths.get("app/src/main/java")).forEach { p ->
            if (p.toString().endsWith(".kt") &&
                String(Files.readAllBytes(p), Charsets.UTF_8)
                    .contains("java.nio.file.Files.")) filesApi++
        }
        check("no-api26-files-minsdk24", filesApi == 0)
        val speed = read("app/src/main/java/com/ali/icyng/SpeedTest.kt")
        check("speedtest-closes-sockets", speed.contains("(s)!!.close()"))

        val xray = read("app/src/main/java/com/ali/icyng/XrayConfig.kt")
        check("custom-consent-not-defeated-by-pin",
            xray.contains("hasUnpinnedInsecure(cfg)") && xray.contains("stripInsecureKeys(cfg)"))
        // SOCKS password-only auth emitted; invalid host not ready.
        val socks = Profile.parse("socks://:secret@example.com:1080#s")
        check("socks-password-only-auth",
            XrayConfig.build(socks, XrayConfig.Options())!!.contains("secret"))
        val badSs = Profile.parseImport(
            "ss://" + java.util.Base64.getEncoder().encodeToString(
                "aes-256-gcm:pass".toByteArray()) + "@999.999.999.999:443#x")
        check("invalid-host-not-ready",
            badSs!!.isEmpty() || badSs!![0]!!.connectability() != "ready")
        println("V302AuditTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
