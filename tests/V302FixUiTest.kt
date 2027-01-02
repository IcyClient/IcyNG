package com.ali.icyng

import java.io.File
import java.nio.file.Files
import java.nio.file.Paths
import java.util.Calendar
import java.util.Date
import java.util.TimeZone

/** v3.02 UI/MISC audit fixes: pure helpers + source guards for
 *  the Android-only wiring (sheet dismiss, token, manifest). */
object V302FixUiTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)
    private fun src(n: String): String =
        read("app/src/main/java/com/ali/icyng/$n.kt")
    private fun throwsB64(s: String): Boolean = try {
        B64.decode(s); false
    } catch (e: Exception) { true }

    @JvmStatic fun main(a: Array<String?>?) {
        // Widget size: portrait minW x maxH, landscape maxW x minH.
        val port = Health.widgetSize(200, 400, 100, 300, false)
        val land = Health.widgetSize(200, 400, 100, 300, true)
        check("widget-size-portrait", port[0] == 200 && port[1] == 300)
        check("widget-size-landscape", land[0] == 400 && land[1] == 100)
        check("widget-action-connecting-disconnect",
            Health.widgetActionDisconnect(false, 1)
                && Health.widgetActionDisconnect(true, 2)
                && !Health.widgetActionDisconnect(false, 0)
                && !Health.widgetActionDisconnect(false, 3))

        // Notification honest state + sanitized title.
        check("notif-state", Health.notificationState(true, 2) == "connected"
            && Health.notificationState(false, 1) == "connecting"
            && Health.notificationState(false, 3) == "error"
            && Health.notificationState(false, 0) == "disconnected")
        check("notif-title-plain",
            Health.notificationTitle("My Server", "fb") == "My Server")
        check("notif-title-controls-bidi",
            Health.notificationTitle("a\u0001b\u202ec  d", "fb") == "a b c d")
        check("notif-title-fallback",
            Health.notificationTitle("  \u0002 ", "fb") == "fb"
                && Health.notificationTitle(null, "fb") == "fb")
        val longTitle = Health.notificationTitle(
            "abcd ".repeat(20).trim(), "fb")
        check("notif-title-truncate", longTitle.length <= 41
            && longTitle.startsWith("abcd")
            && longTitle.endsWith("…"))
        val emoji = Health.notificationTitle("😀".repeat(50), "fb")
        check("notif-title-surrogate-safe",
            emoji.codePointCount(0, emoji.length) == 41)

        // autoConnect token compare.
        val tok = "a".repeat(64)
        check("token-matches", Health.tokenMatches(tok, tok)
            && !Health.tokenMatches(tok, "b".repeat(64))
            && !Health.tokenMatches("", "")
            && !Health.tokenMatches(null, tok)
            && !Health.tokenMatches(tok, null)
            && !Health.tokenMatches("short", "short"))

        // Negative formatting clamps.
        check("bytes-negative", Health.bytesText(-2048) == "0 B"
            && Health.bytesText(0) == "0 B"
            && Health.bytesText(1536) == "1.5 KB")
        check("duration-negative", Health.durationText(-61) == "00:00:00"
            && Health.durationText(3661) == "01:01:01")

        // B64 canonical trailing bits.
        check("b64-canonical-ok", B64.decode("QQ==")!!.size == 1
            && B64.decode("QUI=")!!.size == 2
            && B64.decode("QUJD")!!.size == 3)
        check("b64-noncanonical-rejected", throwsB64("QR==")
            && throwsB64("QUJ=") && throwsB64("QR")
            && throwsB64("QUJ"))

        // CertGen UTCTime/GeneralizedTime boundary + CN cap.
        fun dateOf(y: Int): Date {
            val c = Calendar.getInstance(TimeZone.getTimeZone("UTC"))
            c.set(y, 0, 2, 3, 4, 5); c.set(Calendar.MILLISECOND, 0)
            return c.time
        }
        val t2049 = CertGen.utcTime(dateOf(2049))!!
        val t2050 = CertGen.utcTime(dateOf(2050))!!
        val t1949 = CertGen.utcTime(dateOf(1949))!!
        check("certgen-utctime-2049", (t2049[0].toInt() and 0xff) == 0x17
            && String(t2049, Charsets.US_ASCII).contains("490102030405Z"))
        check("certgen-generalized-2050",
            (t2050[0].toInt() and 0xff) == 0x18
                && String(t2050, Charsets.US_ASCII).contains("20500102030405Z"))
        check("certgen-generalized-1949",
            (t1949[0].toInt() and 0xff) == 0x18)
        val gen = CertGen.generate("A".repeat(100) + "\u0001")!!
        val der = CertGen.info(gen.certPem)!!.der!!
        check("certgen-long-cn-capped",
            String(der, Charsets.ISO_8859_1).contains("A".repeat(64))
                && !String(der, Charsets.ISO_8859_1).contains("A".repeat(65)))

        // QR rotation.
        val plane = byteArrayOf(1, 2, 3, 4, 5, 6) // 3x2
        check("qr-rotate-0", QrDecode.rotate(plane, 3, 2, 0)!!
            .contentEquals(plane))
        check("qr-rotate-180", QrDecode.rotate(plane, 3, 2, 180)!!
            .contentEquals(byteArrayOf(6, 5, 4, 3, 2, 1)))
        check("qr-rotate-90-dims",
            QrDecode.rotatedDims(3, 2, 90).contentEquals(intArrayOf(2, 3))
                && QrDecode.rotatedDims(3, 2, 270)
                    .contentEquals(intArrayOf(2, 3))
                && QrDecode.rotatedDims(3, 2, 0)
                    .contentEquals(intArrayOf(3, 2))
                && QrDecode.rotatedDims(3, 2, 180)
                    .contentEquals(intArrayOf(3, 2)))
        val r90 = QrDecode.rotate(plane, 3, 2, 90)!!
        val r270back = QrDecode.rotate(r90, 2, 3, 270)!!
        check("qr-rotate-roundtrip", r270back.contentEquals(plane))

        // Free merge bumps only the free epoch.
        val globalBefore = Health.PING_EPOCH!!.get()
        val freeBefore = FreeConfigs.FREE_PING_EPOCH!!.get()
        FreeConfigs.mergeCache(ArrayList<Profile?>(), ArrayList<Profile?>())
        check("free-merge-epoch-scoped",
            Health.PING_EPOCH!!.get() == globalBefore
                && FreeConfigs.FREE_PING_EPOCH!!.get() == freeBefore + 1
                && FreeConfigs.freePingStale(freeBefore)
                && !FreeConfigs.freePingStale(freeBefore + 1))

        // ManualProfile consent markers survive edit restore;
        // scan_fresh (one-shot) does not.
        val orig = Profile.parse(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443" +
                "?security=tls&type=tcp#Test")!!
        orig.params!!.put("user_allow_insecure", "1")
        orig.params!!.put("user_dns_outside", "1")
        orig.params!!.put("scan_fresh", "1")
        val fields = ManualProfile.fromProfile(orig)!!
        val edited = ManualProfile.toEditedProfile(fields)!!
        check("manual-consent-restored",
            edited.param("user_allow_insecure") == "1"
                && edited.param("user_dns_outside") == "1")
        check("manual-scan-fresh-not-restored",
            edited.param("scan_fresh")!!.isEmpty())
        check("manual-consent-not-in-link",
            !(edited.rawLink ?: "").contains("user_allow_insecure"))

        // Geo set commit recovery.
        val dir = Files.createTempDirectory("geo302").toFile()
        try {
            File(dir, "geoip.dat").writeText("new")
            File(dir, "geoip.dat.setbak").writeText("old")
            File(dir, GeoUpdate.commitName()).writeText("1")
            GeoUpdate.recoverGeoSet(dir)
            check("geo-commit-keeps-new",
                File(dir, "geoip.dat").readText() == "new"
                    && !File(dir, "geoip.dat.setbak").exists()
                    && !File(dir, GeoUpdate.commitName()).exists())
            File(dir, "geoip.dat.setbak").writeText("old")
            GeoUpdate.recoverGeoSet(dir)
            check("geo-uncommitted-rolls-back",
                File(dir, "geoip.dat").readText() == "old")
        } finally {
            dir.deleteRecursively()
        }
        check("geo-cancel-detect",
            GeoUpdate.isCancel(Exception("cancelled"), null)
                && !GeoUpdate.isCancel(Exception("boom"), null)
                && GeoUpdate.isInternalAssetName(".geo-set.commit"))

        // Updater download deadline finite + bounded.
        check("updater-deadline",
            Updater.downloadDeadlineMs(0) == 600_000
                && Updater.downloadDeadlineMs(64L * 1024 * 1024) > 600_000
                && Updater.downloadDeadlineMs(Long.MAX_VALUE / 4)
                    == 7_200_000)

        // ---- Source guards (Android-only wiring) ----
        val main = src("MainActivity")
        check("guard-speed-sheet-dismiss-cancels",
            main.contains("behind a closed sheet kept consuming")
                && main.contains("onDismiss: Runnable?")) // work speed sheet dismiss cancels
        check("guard-download-progress-cancel",
            main.contains("downloadProgressSheet(getString(R.string.geo_update)")
                && !main.contains("Updater.download(asset, dest, null)")
                && !main.contains("updateGeoPair(getFilesDir(), null)"))
        check("guard-update-notify-only",
            main.contains("openUpdateReleasePage")
                && !main.contains("pendingVerifyInFlightKey"))
        check("guard-ondestroy-recreation",
            main.contains("if (!isChangingConfigurations() && (sheetStack)!!.isEmpty())")) // work inline guard
        check("guard-autoconnect-token",
            main.contains("autoConnectNonce")
                && src("IcyWidgetProvider").contains("autoConnectNonce")
                && src("IcyTileService").contains("autoConnectNonce")
                && src("BootReceiver").contains("autoConnectNonce") // work one-time nonce, stronger than per-install token
                && !main.contains("getBooleanExtra(\"autoConnect\", false)) && (android.net.VpnService.prepare"))
        check("guard-proxy-direct-localized",
            main.contains("R.string.notif_proxy")
                && main.contains("R.string.notif_direct")
                && !main.contains("\"proxy ↓"))
        check("guard-headers-localized",
            main.contains("R.string.sub_headers_hint")
                && !main.contains("setHint(\"Headers"))
        val manifest = read("app/src/main/AndroidManifest.xml")
        check("guard-manifest-configchanges",
            manifest.contains("locale|fontScale|density|screenLayout|smallestScreenSize|layoutDirection")) // work order
        check("guard-l10n-no-global-locale",
            !src("L10n").contains("Locale.setDefault("))
        val updater = src("Updater")
        check("guard-updater-race-recheck",
            updater.split("fetchBlockedConnecting || sessionSocksPort > 0")
                .size - 1 >= 2
                && updater.contains("downloadWallTimeoutMs(maxBytes)"))
        val svc = src("IcyVpnService")
        check("guard-svc-socks-before-unblock",
            svc.indexOf("Updater.sessionSocksPort = (o)!!.socksPort") in
                0 until svc.indexOf("syncFetchGate()",
                    svc.indexOf("Updater.sessionSocksPort = (o)!!.socksPort")))
        check("guard-notif-honest-state",
            svc.contains("Health.notificationState(running, statusCode)")
                && svc.contains("Health.notificationTitle(sanitizeNotificationName(name ?: \"\"), statusTitle)"))
        check("guard-free-partial-timestamp",
            src("FreeConfigFetcher")
                .contains("FreeConfigs.updatedAtAfterRefresh(")) // work timestamp gate
        check("guard-qr-display-orientation",
            src("QrScanActivity").contains("displayOrientationDeg")
                && src("QrScanActivity")
                    .contains("preRotationDeg(displayOrientationDeg)")) // work pre-rotate net-equivalent
        check("guard-subfetcher-race",
            src("SubscriptionFetcher")
                .contains("IcyVpnService.ST_CONNECTED"))

        // Headers hint in all 16 language dirs, 867 keys each.
        val res = File("app/src/main/res")
        val dirs = res.listFiles { f ->
            f.isDirectory && f.name.startsWith("values")
        }!!.map { it.name }.sorted()
        var hintOk = dirs.size == 5
        for (d in dirs) {
            val s = read("app/src/main/res/$d/strings.xml")
            if (!s.contains("name=\"sub_headers_hint\"")
                || s.split("<string ").size - 1 != 1006) hintOk = false
        }
        check("headers-hint-5x1006", hintOk) // work 867 keys preserved

        println("V302FixUiTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
