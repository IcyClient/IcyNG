package com.ali.icyng

import java.io.File

// vc33000 fix2 group C keeper: reaudit defects
// 7,8,25,26,27,28,29,30,32,50,51,52,53,54,55,56,57,58,59,66.
object V33000Fix2GroupCTest {
    @JvmStatic fun main(args: Array<String>) {
        var passed = 0; var failed = 0
        fun check(name: String, ok: Boolean) {
            if (ok) passed++ else { failed++; println("FAIL $name") }
        }
        fun src(name: String): String = File(
            "app/src/main/java/com/ali/icyng/$name").readText()

        // 25 fetchProxyId fail-closed
        check("25-fetch-proxy-blocked",
            Subscription.fetchProxyBlocked("p1") &&
            !Subscription.fetchProxyBlocked("") &&
            !Subscription.fetchProxyBlocked(null) &&
            src("SubscriptionFetcher.kt")
                .contains("fetch-proxy-unsupported"))
        // 26 small-set shrink guard
        check("26-shrink-small",
            Subscription.shrinkGuarded(4, 2) &&
            Subscription.shrinkGuarded(3, 1) &&
            Subscription.shrinkGuarded(10, 5) &&
            !Subscription.shrinkGuarded(10, 8) &&
            !Subscription.shrinkGuarded(2, 1) &&
            !Subscription.shrinkGuarded(1, 0) &&
            !Subscription.shrinkGuarded(0, 0))
        // 27 free truncated/shrink source guard
        check("27-free-shrink",
            FreeConfigs.sourceShrinkBlocked(100, 40) &&
            !FreeConfigs.sourceShrinkBlocked(100, 60) &&
            !FreeConfigs.sourceShrinkBlocked(0, 0) &&
            src("FreeConfigFetcher.kt")
                .contains("truncated response"))
        // 28 download completeness
        check("28-download-complete",
            Updater.downloadComplete(10, 10) &&
            !Updater.downloadComplete(9, 10) &&
            Updater.downloadComplete(9, -1) &&
            src("Updater.kt").contains("download incomplete") &&
            src("GeoUpdate.kt")
                .contains("user asset incomplete"))
        // 29 user-asset + WebDAV through session SOCKS/gate
        val geo = src("GeoUpdate.kt")
        val dav = src("WebDav.kt")
        check("29-socks-gate",
            geo.contains("Health.streamViaSocks") &&
            geo.contains("name, cur, asset?.sha256") &&
            dav.contains("requestViaSocks") &&
            dav.contains("Health.socksConnect") &&
            dav.contains("deferred while connecting"))
        // 30 password only same origin+user
        val cur = WebDav.Config(
            "https://dav.example.com/dav", "user", "secret", true)
        check("30-same-server-keeps",
            WebDav.editedConfig(cur,
                "https://dav.example.com/other", "user", "")
                .password == "secret")
        check("30-new-server-no-password",
            WebDav.editedConfig(cur,
                "https://evil.example.com/dav", "user", "")
                .password == "" &&
            WebDav.editedConfig(cur,
                "https://dav.example.com/dav", "other", "")
                .password == "" &&
            !WebDav.editedConfig(cur,
                "http://dav.example.com/dav", "user", "")
                .allowCleartextHttp)
        // 32 ETag parse + If-Match + verify wiring
        check("32-etag",
            WebDav.parseEtag(
                "<d:multistatus><d:response><d:propstat>" +
                "<d:prop><d:getetag>\"abc123\"</d:getetag>" +
                "</d:prop></d:propstat></d:response>" +
                "</d:multistatus>") == "\"abc123\"" &&
            WebDav.parseEtag("<x/>") == null &&
            dav.contains("If-Match") &&
            dav.contains("If-None-Match") &&
            dav.contains("PUT verify failed"))
        // 50 free profiles live for consent prune
        val d50 = StoreData.Data()
        val fp = Profile(); fp.id = "free1"
        d50.freeProfiles!!.add(fp)
        check("50-live-ids-include-free",
            StoreData.liveProfileIds(d50).contains("free1") &&
            src("Store.kt").contains("liveProfileIds(d)"))
        // 51 options() never overwrites stored strategy
        check("51-speed-fix",
            StoreData.speedFixDomainStrategy(null, false) ==
                "AsIs" &&
            StoreData.speedFixDomainStrategy(
                "IPIfNonMatch", false) == null &&
            StoreData.speedFixDomainStrategy(null, true) ==
                null)
        // 52 gzip CRC/ISIZE verified
        val baos = java.io.ByteArrayOutputStream()
        java.util.zip.GZIPOutputStream(baos).use {
            it.write("hello".toByteArray())
        }
        val gz = baos.toByteArray()
        check("52-gzip-ok",
            String(Subscription.decodeContentEncoding(
                gz, "gzip")!!) == "hello")
        val badCrc = gz.copyOf()
        badCrc[badCrc.size - 8] =
            (badCrc[badCrc.size - 8].toInt() xor 1).toByte()
        var crcThrew = false
        try {
            Subscription.decodeContentEncoding(badCrc, "gzip")
        } catch (e: Exception) {
            crcThrew = e.message!!.contains("crc/isize")
        }
        val badSize = gz.copyOf()
        badSize[badSize.size - 1] =
            (badSize[badSize.size - 1].toInt() xor 1).toByte()
        var sizeThrew = false
        try {
            Subscription.decodeContentEncoding(badSize, "gzip")
        } catch (e: Exception) {
            sizeThrew = e.message!!.contains("crc/isize")
        }
        check("52-gzip-crc-isize", crcThrew && sizeThrew)
        // 53 cadence of enabled sources drives scheduling
        val now = 100000000000L
        check("53-cadence",
            FreeConfigs.isDue(now - 16 * 60000L, now,
                setOf("barryfar")) &&
            !FreeConfigs.isDue(now - 16 * 60000L, now,
                setOf("patterniha")) &&
            FreeConfigs.nextDueAt(now, now,
                setOf("barryfar")) == now + 15 * 60000L)
        // 54 clear-cache failure surfaced
        check("54-clear-failure",
            src("FreeConfigFetcher.kt")
                .contains("free-config cache clear failed"))
        // 55 rollback gate
        check("55-rollback-gate",
            GeoUpdate.rollbackAllowed(true, 100) &&
            !GeoUpdate.rollbackAllowed(false, 100) &&
            !GeoUpdate.rollbackAllowed(true, 0))
        // 56 quarantine failure is not install failure
        check("56-quarantine-not-fatal",
            !geo.contains(
                "geo cn-private quarantine failed") &&
            geo.contains("Reaudit 56"))
        // 57 overdue update check retries soon, not +interval
        check("57-next-check",
            Updater.nextCheckAtMs(0, now, 24) ==
                now + 15 * 60000L &&
            Updater.nextCheckAtMs(now - 48 * 3600000L, now,
                24) == now + 15 * 60000L &&
            Updater.nextCheckAtMs(now, now, 24) ==
                now + 24 * 3600000L &&
            Updater.nextCheckAtMs(now, now, 0) == 0L)
        // 58 saveSettings rollback on partial failure
        val store58 = object : WebDav.SecretSettings {
            val m = HashMap<String, String>()
            val b = HashMap<String, Boolean>()
            var failKey: String? = null
            init {
                m[WebDav.KEY_URL] = "https://old.example.com"
                m[WebDav.KEY_USER] = "olduser"
                m[WebDav.KEY_PASS] = "oldpass"
            }
            override fun getSecret(key: String): String? = m[key]
            override fun setSecret(
                key: String, value: String): Boolean {
                if (key == failKey) return false
                m[key] = value; return true
            }
            override fun getBool(key: String, def: Boolean) =
                b[key] ?: def
            override fun setBool(key: String, value: Boolean) {
                b[key] = value
            }
        }
        store58.failKey = WebDav.KEY_PASS
        val saved58 = WebDav.saveSettings(store58,
            WebDav.Config("https://new.example.com",
                "newuser", "newpass", false))
        check("58-save-rollback",
            !saved58 &&
            store58.m[WebDav.KEY_URL] ==
                "https://old.example.com" &&
            store58.m[WebDav.KEY_USER] == "olduser" &&
            store58.m[WebDav.KEY_PASS] == "oldpass")
        // 59 percent-encoded traversal rejected
        check("59-encoded-traversal",
            WebDav.normalizeBaseUrl(
                "https://dav.example.com/%2e%2e/secret",
                false) == null &&
            WebDav.normalizeBaseUrl(
                "https://dav.example.com/a%2fb", false) ==
                null &&
            WebDav.normalizeBaseUrl(
                "https://dav.example.com/%252e%252e/x",
                false) == null &&
            WebDav.normalizeBaseUrl(
                "https://dav.example.com/dav/files",
                false) == "https://dav.example.com/dav/files")
        // 7/8 heal verified + per-slot stamps + full scrub
        val store = src("Store.kt")
        check("7-heal-verified",
            store.contains("preserveCorruptGenerations(\n" +
                "                            StoreData.CORRUPT_KEYS, enc)") &&
            store.contains("verifiedEncryptedCopy(\"dataEnc\"") &&
            store.contains("future-version primary"))
        check("8-per-slot-stamps-scrub",
            store.contains("dataGenBackup2") &&
            store.contains("dataGenBackup3") &&
            !store.contains(
                "slotGen(\"dataGenBackup\"),\n            slotGen(\"dataGenBackup\")") &&
            store.split("for (key in StoreData.CORRUPT_KEYS)")
                .size >= 3)
        check("8-no-plain-backup-write",
            !store.contains("putString(\"dataPlainBackup\""))
        // 66 copy/snapshot/encode edges
        val d66 = StoreData.Data()
        d66.profiles = null
        d66.freeProfiles = null
        check("66-copy-null-safe",
            d66.copy() != null &&
            StoreData.encode(d66) != null &&
            !StoreData.hasUserContent(d66))
        val m1 = mapOf<String?, Any?>("a" to "1")
        val m2 = mapOf<String?, Any?>("a" to 1)
        check("66-checksum-typed",
            StoreData.snapshotChecksum(m1) !=
                StoreData.snapshotChecksum(m2))
        val future = StoreData.decode(
            "{\"version\":2,\"profiles\":[]," +
            "\"generation\":99999999999999999," +
            "\"savedAtMs\":99999999999999999}")
        check("66-stamps-clamped",
            future!!.generation <= 1000000000000L &&
            future.savedAtMs == 0L)
        println("V33000Fix2GroupCTest: $passed passed, " +
            "$failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
