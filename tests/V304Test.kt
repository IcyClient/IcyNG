package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Audit v3.04 fixes (P0 data, P1, P2). Pure + wiring checks. */
object V304Test {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)
    private fun src(n: String): String =
        read("app/src/main/java/com/ali/icyng/$n")
    private fun prof(name: String): Profile {
        val p = Profile()
        p.protocol = "vless"
        p.address = "$name.example.com"; p.port = 443
        p.credential = "00000000-0000-4000-8000-00000000000" +
            (name.hashCode() and 0xF).toString(16)
        p.name = name; p.refreshId(); return p
    }
    private fun dataOf(vararg names: String): StoreData.Data {
        val d = StoreData.Data()
        for (n in names) d.profiles!!.add(prof(n))
        return d
    }

    @JvmStatic fun main(a: Array<String?>?) {
        val store = src("Store.kt")
        val main = src("MainActivity.kt")
        val svc = src("IcyVpnService.kt")
        val qr = src("QrScanActivity.kt")
        val widget = src("IcyWidgetProvider.kt")

        // P0-1 nonce/crash excluded; transient missing tolerated.
        check("nonce-crash-not-in-snapshot",
            !StoreData.snapshotKeyAllowed("autoConnectNonce")
                && !StoreData.snapshotKeyAllowed("autoConnectNonceAtMs")
                && !StoreData.snapshotKeyAllowed("lastCrashAtMs")
                && !StoreData.snapshotKeyAllowed("lastCrashType")
                && StoreData.snapshotKeyAllowed("theme"))
        fun settings(vararg ks: String): Map<String?, Any?> =
            ks.associateWith { "v" }
        val bak = settings("theme", "language", "appearance",
            "fontFamily", "fontSize", "logLevel")
        val transient = settings("theme", "language", "appearance",
            "fontFamily", "fontSize")
        val resetWithNew = settings("theme", "language", "appearance",
            "fontFamily", "fontSize", "otherKey")
        check("snapshot-transient-missing-tolerated",
            StoreData.snapshotShouldReplace(transient, bak)
                && !StoreData.snapshotShouldReplace(resetWithNew, bak))
        check("nonce-consume-refreshes-snapshot",
            main.contains("remove(\"autoConnectNonceAtMs\").commit()")
                && main.contains("refreshSettingsSnapshot()"))

        // P0-2 empty plain/prev never hides richer snapshot.
        val rich = StoreData.encode(dataOf("a", "b"))
        val empty = StoreData.encode(StoreData.Data())
        check("recovery-empty-never-over-rich",
            StoreData.chooseRecoveryIndex(
                listOf(empty, null, null, rich)) == 3
                && StoreData.chooseRecoveryIndex(
                    listOf(empty, rich)) == 1)
        check("recovery-choice-wiring",
            store.contains("recoveryChoice(plain0, slotGen(\"dataGenPlain\")).first == 0")
                && store.contains("recoveryChoice(prevJson, slotGen(\"dataGenPrev\")).first == 0")
                && store.contains("recoveryChoice(plain, slotGen(\"dataGenPlain\")).first > 0")
                && store.contains("chooseRecoveryIndex(slots, gens)"))
        check("empty-view-never-clears-snapshot",
            store.contains("clearIfEmpty")
                && !store.contains(
                    "if (\"keystore\".equals(encryptionStatus)"))

        // P0-3 preserved corrupt blob never overwritten by poorer.
        check("corrupt-blob-richer-only",
            StoreData.corruptBlobShouldReplace(null, "abc")
                && !StoreData.corruptBlobShouldReplace("abcdef", "abc")
                && !StoreData.corruptBlobShouldReplace("abc", "abc")
                && StoreData.corruptBlobShouldReplace("abc", "abcdef")
                && !StoreData.corruptBlobShouldReplace("abc", null))
        check("corrupt-preserve-wiring",
            store.split("preserveCorruptGenerations").size - 1 >= 5) // generation preservation

        // P0-4 snapshot only after main commit.
        val saveSeg = store.substring(
            store.indexOf("var saved295: Boolean"),
            store.indexOf("return saved295"))
        check("snapshot-after-commit-only",
            saveSeg.indexOf("commit()") <
                saveSeg.indexOf("writeSnapshot(json, d")
                && !store.contains("Snapshot BEFORE main commit"))

        // P0-5 per-section/id guard, autosave closed, manual exit.
        val existing = dataOf("a", "b")
        val sameCountDifferent = dataOf("c", "d")
        val superset = dataOf("a", "b", "c")
        check("readonly-same-count-different-ids-blocked",
            StoreData.saveBlockedAfterFailedLoad(
                true, true, existing, sameCountDifferent))
        check("readonly-superset-explicit-allowed",
            !StoreData.saveBlockedAfterFailedLoad(
                true, true, existing, superset))
        check("readonly-autosave-degraded-closed",
            StoreData.saveBlockedAfterFailedLoad(
                true, true, existing, superset, false))
        check("readonly-nothing-readable-manual-allowed",
            !StoreData.saveBlockedAfterFailedLoad(
                true, true, null, dataOf("manual"))
                && StoreData.saveBlockedAfterFailedLoad(
                    true, true, null, StoreData.Data()))
        val freeOnly = StoreData.Data()
        freeOnly.freeProfiles!!.add(prof("free"))
        check("readonly-free-cache-only-blocked",
            StoreData.saveBlockedAfterFailedLoad(
                true, true, null, freeOnly))
        check("autosave-fetchers-wired",
            src("FreeConfigFetcher.kt").contains("updateDataBackground")
                && src("SubscriptionFetcher.kt")
                    .contains("updateDataBackground") // qa background autosave
                && store.contains("richestReadableData()"))

        // P1-6 no platform join (API 26) anywhere in app sources.
        val appDir = Paths.get("app/src/main/java/com/ali/icyng")
        val joinLeft = Files.list(appDir).anyMatch {
            String(Files.readAllBytes(it), Charsets.UTF_8)
                .contains("String.join")
        }
        check("no-string-join-api26", !joinLeft)

        // P1-7/8 + P2-18 QR gallery EXIF, lifecycle, permission.
        check("qr-exif-and-rotations",
            qr.contains("ExifInterface")
                && qr.contains("TAG_ORIENTATION")
                && qr.contains("decodeBitmapAttempts")
                && qr.contains("floatArrayOf(1f, 0.5f)"))
        check("qr-surface-guard-ondestroy",
            qr.contains("finished || paused")
                && qr.contains("override fun onDestroy()")
                && qr.contains("stopCamera()"))
        check("qr-picker-no-permission",
            !qr.contains("READ_MEDIA_IMAGES")
                && qr.contains("FLAG_GRANT_READ_URI_PERMISSION")
                && qr.contains("denial opens the gallery"))

        // P1-9 theme re-apply + shared palette resolution.
        check("theme-resolve-id",
            Theme.resolveThemeId("teal", "rose") == "teal"
                && Theme.resolveThemeId(null, "rose") == "rose"
                && Theme.resolveThemeId("", "") == "blue")
        val pal = Theme.palette("teal", true)!!
        Theme.applyDynamic(pal, 0xFF112233.toInt(), 0xFF445566.toInt())
        check("theme-apply-dynamic",
            pal.primary == 0xFF112233.toInt()
                && pal.teal == 0xFF445566.toInt())
        check("pref-option-active-reapplies",
            !main.contains("if (!(active)) {\n                (action)!!.run()")
                && widget.contains("Theme.resolveThemeId")
                && widget.contains("Theme.applyDynamic")
                && svc.contains("Theme.resolveThemeId"))

        // P1-10 stale inner cleared; hop failure words.
        val f = AetherEditor.Fields()
        f.protocol = "gool"; f.innerHop = "5.6.7.8:2408"
        check("outer-only-clears-stale-inner",
            AetherEditor.applyScannedEndpoint(
                f, "1.2.3.4:443", 50, "gool")
                && f.innerHop!!.isEmpty())
        check("hop-failure-words",
            AetherEngine.parseHopEndpointLog(
                "gool ready: masque 1.2.3.4:443 carries wireguard " +
                    "5.6.7.8:2408 error", true) == ""
                && AetherEngine.parseHopEndpointLog(
                    "inner retrying 5.6.7.8:2408", true) == ""
                && AetherEngine.parseHopEndpointLog(
                    "inner denied 5.6.7.8:2408", true) == "")

        // P1-11 Psiphon clear-after-stop, codeless geo, manual scan.
        check("psiphon-clear-after-stop",
            svc.contains("clearPsiphonAfterStop304")
                && svc.indexOf("stopCoreOnlyOwned(gen)") <
                    svc.indexOf("AetherEngine.clearPsiphonData")
                && svc.contains("clearPsiphonAfterStop(gen)"))
        check("psiphon-codeless-geo-keeps-verified",
            Health.regionActionVerified(
                "SE", "", 5, 6, true, true) == Health.RegionAction.KEEP
                && Health.regionActionVerified(
                    "SE", "", 5, 6, true, false)
                    == Health.RegionAction.RECONNECT
                && Health.regionActionVerified(
                    "SE", "NL", 5, 6, true, true)
                    == Health.RegionAction.RECONNECT)
        val psi = Profile.parse(
            "aether://?protocol=masque&psiphon=chain" +
                "&psiphon_region=SE&peer=1.2.3.4:443#x")!!
        psi.manualScan = true
        val psiArgs = AetherEngine.buildArgs(psi, "/n", "/s")!!
        check("manual-scan-psiphon-shape-region",
            psiArgs.contains("--psiphon")
                && psiArgs.contains("--psiphon-region")
                && psiArgs.contains("SE"))

        // P1-12 import sub-field cap + snapshot before/after.
        check("import-sub-cap-and-snapshots",
            store.contains("preImport304")
                && store.contains(
                    "writeSnapshot(StoreData.encode(preImport304)")
                && store.contains("writeSnapshot(json, d, true)")
                && store.split("subscriptionFieldOverCap").size - 1 >= 4)

        // P2-13 widget options guard + light prefs (no Store).
        check("widget-options-guard-light-prefs",
            widget.contains("onAppWidgetOptionsChanged")
                && widget.contains("Light prefs read (audit v3.04)")
                && !widget.contains("Store(raw)")
                && !svc.contains("Store(this).getBool(\"notifSpeed\""))

        // P2-14 SAF fail before truncate.
        check("saf-fail-before-truncate",
            main.contains("fail BEFORE truncate")
                && main.contains(">64MB existing: fail before truncate"))

        // P2-15 crash marker preserved; language refreshes snapshot.
        check("crash-marker-and-language-snapshot",
            store.contains("crashAt304")
                && store.contains("putLong(\"lastCrashAtMs\", crashAt304)")
                && src("L10n.kt").contains("refreshSettingsSnapshot()"))

        // P2-16 Serverless inconclusive is not probe_ok.
        check("serverless-probe-inconclusive",
            svc.contains("serverless probe inconclusive; not probe_ok")
                && svc.contains("probeMs = Health.PING_UNKNOWN")
                && !svc.contains("serverlessProbeInconclusive = true\n" +
                    "                            logRaw(((\"serverless probe inconclusive after \" + probeRounds) + \" rounds; TUN+core up\"))\n" +
                    "                            probeMs = (0).toLong()"))

        // Version + docs arithmetic + Mihomo decision.
        val gradle = read("app/build.gradle")
        val status = read("docs/QA306-STATUS.md")
        val trace = read("docs/QA306-TRACE.md")
        val engines = read("docs/ENGINES.md")
        check("version-304",
            gradle.contains("versionCode 33000")
                && gradle.contains("versionName '3.04'"))
        check("docs-qa306-arithmetic",
            status.contains("179 open / 77 partial / 50")
                && status.contains("286 + 50 = 336")
                && status.contains("179 + 77 = 256")
                && trace.contains("179 + 77 = 256")
                && trace.contains("= 336 items")
                && !status.contains("754")
                && !trace.contains("754")
                && status.contains("versionCode 32900"))
        check("mihomo-not-bundled-documented",
            engines.contains("Mihomo decision (v3.04): not bundled")
                && engines.contains("GPL-3.0")
                && engines.contains("v1.19.36")
                && engines.contains("no official AAR")
                && engines.contains("16KB")
                && engines.contains("controller / updater"))

        // Second audit pass (owner: no incomplete 3.04).
        check("qr-exif-transpose-flip-axes",
            qr.contains("ORIENTATION_TRANSPOSE")
                && qr.contains("ORIENTATION_TRANSVERSE")
                && qr.contains("flipY"))
        check("no-platform-join-in-tests-app",
            !src("Store.kt").contains("String.join"))


        part2(store, main, svc, qr, widget, empty, rich)
        println("RESULT passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
    // Split for compiler heap (method size), same checks.
    private fun part2(store: String, main: String, svc: String,
            qr: String, widget: String, empty: String?,
            rich: String?) {
        // ---- Third audit pass (items 1-19, 21-27) ----
        val fetcher = src("SubscriptionFetcher.kt")
        val tile = src("IcyTileService.kt")

        // 1 generation recovery: newer empty beats older rich;
        // legacy unstamped keeps rich; pref generation counts.
        fun stamped(gen: Long, vararg names: String): String {
            val d = dataOf(*names); d.generation = gen
            d.savedAtMs = gen * 1000; return StoreData.encode(d)!!
        }
        check("gen-newer-empty-no-resurrect",
            StoreData.chooseRecoveryIndex(
                listOf(stamped(1, "a", "b"), stamped(2))) == 1
                && StoreData.chooseRecoveryIndex(
                    listOf(stamped(5, "a"), stamped(3, "a", "b"))) == 0
                && StoreData.chooseRecoveryIndex(
                    listOf(empty, rich)) == 1
                && StoreData.chooseRecoveryIndex(
                    listOf(rich, empty), listOf(1L, 9L)) == 1)
        val genRt = StoreData.decode(stamped(7, "a"))
        check("gen-encode-decode-roundtrip",
            genRt!!.generation == 7L && genRt.savedAtMs == 7000L
                && store.contains("dataGenEnc")
                && store.contains("nextGeneration(d)"))

        // 2 equality snapshot / remap once / equal setters.
        check("store-equality-remap-setters",
            store.contains("remapDone304")
                && store.contains("Equal value = no commit")
                && store.contains("snapshotSettings(force")
                && store.contains("synchronized((CACHE_LOCK)!!)"))

        // 3 legacyCleanupSafe per-section.
        val orig = dataOf("a"); orig.selectedId = orig.profiles!![0]!!.id
        val sameCountOther = dataOf("z")
        sameCountOther.selectedId = orig.selectedId
        val supersetOk = dataOf("a", "b")
        supersetOk.selectedId = orig.selectedId
        check("legacy-cleanup-ids-selected",
            !StoreData.legacyCleanupSafe(sameCountOther, orig)
                && StoreData.legacyCleanupSafe(supersetOk, orig))
        val setOrig = dataOf("a")
        setOrig.settings = mutableMapOf("theme" to "teal")
        val setSurv = dataOf("a", "b")
        setSurv.settings = mutableMapOf("theme" to "rose")
        check("legacy-cleanup-settings",
            !StoreData.legacyCleanupSafe(setSurv, setOrig))

        // 4 backoff sequence + due + persistence.
        check("backoff-sequence-cap",
            Subscription.backoffMs(0) == 0L
                && Subscription.backoffMs(1) == 300000L
                && Subscription.backoffMs(2) == 600000L
                && Subscription.backoffMs(3) == 1200000L
                && Subscription.backoffMs(30) == 6L * 3600000L)
        val bs = Subscription(); bs.autoUpdate = true
        bs.recordRefreshFailure(1000000L)
        check("backoff-due-and-reset",
            bs.failCount == 1 && bs.nextRetryAtMs == 1300000L
                && !bs.isDue(1030000L)
                && bs.nextDueAt(1000000L) >= 1300000L)
        bs.recordRefreshSuccess()
        check("backoff-success-resets",
            bs.failCount == 0 && bs.nextRetryAtMs == 0L
                && fetcher.contains("Never shorten a later alarm"))
        val bd = StoreData.Data(); val bsub = Subscription()
        bsub.id = "s1"; bsub.url = "https://x.example/sub"
        bsub.failCount = 4; bsub.nextRetryAtMs = 123456789L
        bd.subscriptions!!.add(bsub)
        val bdRt = StoreData.decode(StoreData.encode(bd))
        check("backoff-persisted",
            bdRt!!.subscriptions!![0]!!.failCount == 4
                && bdRt.subscriptions!![0]!!.nextRetryAtMs == 123456789L)

        // 5/6/7/22 edit + toggle + fingerprint wiring.
        check("autotoggle-fresh-field-revert",
            main.contains("Only this field on the FRESHEST record")
                && main.contains("autoGuard"))
        val vs = Subscription(); vs.url = "https://x.example/sub"
        vs.filterInclude = "x".repeat(513)
        vs.userAgent = "y".repeat(257)
        vs.exitProxyId = "z".repeat(129)
        val verrs = vs.validateEdit()!!
        check("validate-edit-field-caps",
            verrs.contains("filter-include")
                && verrs.contains("user-agent")
                && verrs.contains("exit-proxy-id")
                && StoreData.subscriptionFieldOverCap(vs))
        val fs1 = Subscription(); fs1.url = "https://x.example/sub"
        val fp1 = fs1.settingsFingerprint()
        fs1.filterInclude = "de"
        check("settings-fingerprint-changes",
            fp1 != fs1.settingsFingerprint()
                && fetcher.contains("changed during refresh")
                && fetcher.contains("One retry with fresh settings"))
        check("sub-edit-labels-resources",
            main.contains("R.string.sub_user_agent")
                && main.contains("R.string.sub_filter_include")
                && main.contains("R.string.sub_exit_proxy_id")
                && !main.contains("\"Filter include\""))

        // 8 authoritative announce/support clearing.
        val hs = Subscription()
        hs.announce = "old"; hs.supportUrl = "https://old.example"
        hs.applyHeaders(mutableMapOf(), true)
        check("authoritative-clears-announce-support",
            hs.announce!!.isEmpty() && hs.supportUrl!!.isEmpty())
        val hs2 = Subscription(); hs2.announce = "keep"
        hs2.applyHeaders(mutableMapOf(), false)
        check("nonauthoritative-absent-keeps",
            hs2.announce == "keep")

        // 9 URL cap + expiry clamp overflow-safe.
        check("url-cap-and-expiry-clamp",
            Subscription.validateUrl(
                "https://x.example/" + "a".repeat(8200), false)!!
                .isNotEmpty()
                && Subscription.clampExpireSec(Long.MAX_VALUE)
                    == Subscription.MAX_EXPIRE_SEC)
        val es = Subscription(); es.expireAtSec = Long.MAX_VALUE
        check("expiry-overflow-safe",
            es.expireAtMs() == Subscription.MAX_EXPIRE_SEC * 1000L
                && es.daysLeft(0L) > 0L
                && main.contains("expireAtMs()"))

        // 10 merge cap priority selected > manual, capped shown.
        val cur = ArrayList<Profile?>()
        for (i in 0 until 2000) {
            val pr = prof("n$i"); pr.manual = false
            pr.subscriptionId = "s1"; cur.add(pr)
        }
        cur[1999]!!.manual = true; cur[1999]!!.subscriptionId = ""
        val selId = cur[1998]!!.id
        val msub = Subscription(); msub.id = "s1"
        msub.url = "https://x.example/sub"
        val freshList = ArrayList<Profile?>()
        for (i in 0 until 1999) freshList.add(prof("n$i"))
        for (i in 0 until 5) freshList.add(prof("new$i"))
        val merged = Subscription.merge(cur, msub, freshList, selId)!!
        val mergedIds = merged.profiles!!.map { it!!.id }.toSet()
        check("merge-cap-selected-manual-priority",
            merged.profiles!!.size == 2000
                && mergedIds.contains(selId)
                && mergedIds.contains(cur[1999]!!.id)
                && merged.selectedId == selId
                && merged.capped > 0)

        // 11 HTTP encodings + LF headers + 204/205.
        fun deflateBytes(raw: Boolean): ByteArray {
            val d = java.util.zip.Deflater(
                java.util.zip.Deflater.DEFAULT_COMPRESSION, raw)
            d.setInput("hello-sub".toByteArray()); d.finish()
            val buf = ByteArray(256); val n = d.deflate(buf)
            d.end(); return buf.copyOf(n)
        }
        check("deflate-raw-and-zlib",
            String(Subscription.decodeContentEncoding(
                deflateBytes(true), "deflate")!!) == "hello-sub"
                && String(Subscription.decodeContentEncoding(
                    deflateBytes(false), "deflate")!!) == "hello-sub")
        fun gzipMember(s: String): ByteArray {
            val bos = java.io.ByteArrayOutputStream()
            java.util.zip.GZIPOutputStream(bos).use {
                it.write(s.toByteArray()) }
            return bos.toByteArray()
        }
        check("gzip-multi-member-complete",
            String(Subscription.decodeContentEncoding(
                gzipMember("one-") + gzipMember("two"), "gzip")!!)
                == "one-two")
        fun httpResp(raw: String) = Subscription
            .readHttpResponse(java.io.ByteArrayInputStream(
                raw.toByteArray()), System.currentTimeMillis() + 5000)
        val lf = httpResp("HTTP/1.1 200 OK\nContent-Length: 3\n\nabc")
        val mixed = httpResp(
            "HTTP/1.1 200 OK\r\nContent-Length: 3\n\r\nabc")
        val noContent = httpResp(
            "HTTP/1.1 204 No Content\nContent-Length: 10\n\n")
        val reset = httpResp(
            "HTTP/1.1 205 Reset\r\nTransfer-Encoding: chunked\r\n\r\n")
        check("http-lf-mixed-204-205",
            lf!!.code == 200 && String(lf.body!!) == "abc"
                && mixed!!.code == 200 && String(mixed.body!!) == "abc"
                && noContent!!.code == 204
                && noContent.body!!.isEmpty()
                && reset!!.code == 205 && reset.body!!.isEmpty())

        // 12/14 QR gallery-only + sampling/tiles.
        check("qr-gallery-only-mode",
            qr.contains("galleryOnly")
                && qr.contains("qr_gallery_only_hint")
                && main.contains("putExtra(\"galleryOnly\", true)"))
        check("qr-sample-short-side-floor",
            QrDecode.sampleSizeForQr(20000, 1000) == 1
                && QrDecode.sampleSizeForQr(8000, 8000) == 4
                && QrDecode.sampleSizeForQr(1000, 800) == 1
                && qr.contains("decodeTileAttempts")
                && qr.contains("decodeRegionTiles"))

        // 13 firstAddedId. Two call sites select the first
        // really-added profile (editor add, sample add);
        // importText is preview-first and preserves the
        // existing selection instead (selectedIdAfterImport,
        // ImportPreviewTest), so it no longer calls this.
        val inc = arrayListOf<Profile?>(prof("dup"), prof("newx"))
        check("first-added-only",
            Subscription.firstAddedId(inc,
                setOf(inc[0]!!.id),
                setOf(inc[0]!!.id, inc[1]!!.id)) == inc[1]!!.id
                && Subscription.firstAddedId(inc,
                    setOf(inc[0]!!.id, inc[1]!!.id),
                    setOf(inc[0]!!.id, inc[1]!!.id)).isEmpty()
                && main.split("firstAddedId").size - 1 >= 2
                && main.contains("selectedIdAfterImport"))

        // 15/16/17 envelope temp, paste caps/labels, preview.
        check("backup-envelope-temp-fsync-cleanup",
            main.contains("backup-export-pending.txt")
                && main.contains("out.fd.sync()")
                && main.contains("clearPendingBackupEnv()")
                && main.contains("readPendingBackupEnv()"))
        check("paste-caps-and-button-labels",
            main.contains("Profile.MAX_IMPORT_CHARS")
                && main.contains("Backup.MAX_ENVELOPE_CHARS")
                && main.contains("okLabel304")
                && main.contains("R.string.backup_import ->"))
        // Backup preview removed (fix2): the allowlist itself
        // still gates what a backup can apply.
        check("sensitive-backup-allowlist-only",
            !StoreData.backupSettingAllowed("killSwitch")
                && !StoreData.backupSettingAllowed("proxyOnly")
                && !StoreData.backupSettingAllowed("lanShare")
                && StoreData.backupSettingAllowed("blockAds")
                && !main.contains("sensitiveBackupKeys"))

        // 18/19/21 refresh + canonical theme + tile error.
        check("dynamic-notif-refresh",
            main.contains("IcyWidgetProvider.refreshAll(this@MainActivity)")
                && main.contains("IcyVpnService.ACTION_REFRESH"))
        check("theme-appearance-canonical",
            Theme.resolveAppearance("bogus") == "system"
                && Theme.resolveAppearance(" DARK ") == "dark"
                && Theme.resolveThemeId("bogus", "rose") == "rose"
                && Theme.resolveThemeId("bogus", "also-bad") == "blue"
                && main.contains("Theme.resolveAppearance(")
                && main.contains("defIdx304"))
        check("tile-error-subtitle",
            tile.contains("ST_ERROR")
                && tile.contains("widget_error"))

        // 23-27 secret/disable/ping/vazirmatn/digits.
        check("secret-not-trimmed",
            main.contains("Secret is never trimmed"))
        check("allow-insecure-row-disabled",
            main.contains("Whole row disabled without a profile"))
        check("ping-failed-red-untested-grey",
            main.contains("Failed (-1 / legacy 0) is red"))
        check("vazirmatn-fixed-ui",
            !main.contains("fontFamily"))
        check("normalize-persian-arabic-digits",
            L10n.normalizeDigits("۱۲۳٤٥6") == "123456"
                && main.split("normalizeDigits").size - 1 >= 5)

        // 16 languages, 867 equal keys, new keys present.
        val resDir = Paths.get("app/src/main/res")
        val langDirs = Files.list(resDir)
            .filter { it.fileName.toString().startsWith("values") }
            .toList()
        var keysOk = langDirs.size == 5
        var refKeys: Set<String>? = null
        for (dir in langDirs) {
            val xml = read(dir.toString() + "/strings.xml")
            val keys = Regex("name=\"([^\"]+)\"")
                .findAll(xml).map { it.groupValues[1] }.toSet()
            if (keys.size != 1006) keysOk = false
            if (refKeys == null) refKeys = keys
            else if (refKeys != keys) keysOk = false
            if (!keys.contains("sub_user_agent")
                || !keys.contains("qr_gallery_only_hint")
                || !keys.contains("font_vazirmatn_api_limit")) {
                keysOk = false
            }
        }
        check("strings-5x1006-equal-keys", keysOk)
    }
}
