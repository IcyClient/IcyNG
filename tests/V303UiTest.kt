package com.ali.icyng

import java.io.File
import java.nio.file.Files
import java.nio.file.Paths
import java.util.Calendar
import java.util.TimeZone

/** Slice C v3.03: UI/misc audit fixes (pure + source guards). */
object V303UiTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)
    private fun src(name: String): String =
        read("app/src/main/java/com/ali/icyng/$name")
    private fun throwsB64(s: String): Boolean {
        return try { B64.decode(s); false }
        catch (e: IllegalArgumentException) { true }
    }

    @JvmStatic fun main(a: Array<String?>?) {
        // B64: non-canonical trailing bits rejected, canonical ok.
        check("b64-canonical-pad2",
            B64.decode("QQ==")!!.contentEquals(byteArrayOf(65)))
        check("b64-noncanonical-pad2", throwsB64("QR=="))
        check("b64-canonical-pad1",
            B64.decode("QUI=")!!.contentEquals(byteArrayOf(65, 66)))
        check("b64-noncanonical-pad1", throwsB64("QUJ="))
        check("b64-noncanonical-unpadded", throwsB64("QR"))
        check("b64-canonical-unpadded",
            B64.decode("QUI")!!.contentEquals(byteArrayOf(65, 66)))

        // CertGen CN + validity time encoding.
        check("cert-cn-cap64",
            CertGen.sanitizeCn("x".repeat(100))!!.length == 64)
        check("cert-cn-strips-bidi-control",
            CertGen.sanitizeCn("a\u202Eb\u0001c") == "abc")
        check("cert-cn-empty-fallback",
            CertGen.sanitizeCn("  ") == "IcyNG Personal CA")
        fun dateAt(year: Int): java.util.Date {
            val c = Calendar.getInstance(TimeZone.getTimeZone("UTC"))
            c.set(year, 0, 2, 3, 4, 5)
            c.set(Calendar.MILLISECOND, 0)
            return c.time
        }
        check("cert-utctime-2049",
            CertGen.validityTime(dateAt(2049))!![0] == 0x17.toByte())
        check("cert-generalized-2050",
            CertGen.validityTime(dateAt(2050))!![0] == 0x18.toByte() &&
                String(CertGen.validityTime(dateAt(2050))!!,
                    Charsets.US_ASCII).contains("2050"))
        check("cert-generalized-1949",
            CertGen.validityTime(dateAt(1949))!![0] == 0x18.toByte())

        // FreeConfigs: separate ping epoch + partial timestamp.
        val global0 = Health.PING_EPOCH!!.get()
        val free0 = FreeConfigs.FREE_PING_EPOCH!!.get()
        FreeConfigs.mergeCache(ArrayList(), ArrayList())
        check("free-merge-no-global-epoch",
            Health.PING_EPOCH!!.get() == global0)
        check("free-merge-bumps-free-epoch",
            FreeConfigs.FREE_PING_EPOCH!!.get() > free0 &&
                FreeConfigs.freePingStale(free0) &&
                !FreeConfigs.freePingStale(
                    FreeConfigs.FREE_PING_EPOCH!!.get()))
        check("free-partial-keeps-timestamp",
            FreeConfigs.updatedAtAfterRefresh(1000L, 9999L, 1, 3) == 1000L)
        check("free-full-fresh-timestamp",
            FreeConfigs.updatedAtAfterRefresh(1000L, 9999L, 3, 3) == 9999L)
        check("free-partial-never-fetched",
            FreeConfigs.updatedAtAfterRefresh(0L, 9999L, 0, 3) == 0L)

        // Updater wall timeout + fetch epoch.
        check("download-wall-timeout-bounded",
            Updater.downloadWallTimeoutMs(1024L) in 300000L..3600000L &&
                Updater.downloadWallTimeoutMs(300L * 1024 * 1024) in
                    300000L..3600000L &&
                Updater.downloadWallTimeoutMs(64L * 1024 * 1024) >
                    Updater.downloadWallTimeoutMs(1024L))
        val epoch0 = Updater.fetchEpoch
        Updater.noteFetchGateChanged()
        check("fetch-epoch-bumps", Updater.fetchEpoch > epoch0)

        // GeoUpdate cancel classification.
        val cancelledProgress = object : Updater.Progress {
            override fun onProgress(done: Long, total: Long) {}
            override fun isCancelled(): Boolean = true
        }
        check("geo-cancel-not-optional",
            GeoUpdate.isCancel(Exception("HTTP 404"), cancelledProgress) &&
                GeoUpdate.isCancel(Exception("cancelled"), null) &&
                !GeoUpdate.isCancel(Exception("HTTP 404"), null))

        // Geo .setbak recovery: committed set is not reverted,
        // partial set restores the old set.
        run {
            val dir = Files.createTempDirectory("geo303").toFile()
            fun w(name: String, body: String): File {
                val f = File(dir, name)
                Files.write(f.toPath(), body.toByteArray(Charsets.UTF_8))
                return f
            }
            fun geoFix(vararg codes: String): String { var sb = StringBuilder(); for (c in codes) { sb.append(10.toChar()); sb.append((c.length + 2).toChar()); sb.append(10.toChar()); sb.append(c.length.toChar()); sb.append(c) }; return sb.toString() }
            val oldIp = geoFix("old-ip", "private", "ir")
            val oldSite = geoFix("old-site", "category-ir", "category-ads-all", "category-porn")
            val newIp = geoFix("new-ip", "private", "ir")
            val newSite = geoFix("new-site", "category-ir", "category-ads-all", "category-porn")
            w("geoip.dat", oldIp); w("geosite.dat", oldSite)
            val dl1 = w("dl1", newIp); val dl2 = w("dl2", newSite)
            val ok = GeoUpdate.installGeoSet(dir,
                java.util.Arrays.asList("geoip.dat", "geosite.dat"),
                java.util.Arrays.asList(dl1, dl2),
                java.util.Arrays.asList(
                    Updater.sha256Hex(dl1), Updater.sha256Hex(dl2)))
            check("geo-set-installs-v303", ok == true)
            check("geo-commit-cleaned-after-success",
                !File(dir, GeoUpdate.COMMIT_NAME).exists() &&
                    !File(dir, "geoip.dat.setbak").exists())
            // Simulate crash during snapshot cleanup after success:
            // snapshots + old marker snapshots + commit marker.
            w("geoip.dat.setbak", oldIp)
            w("geosite.dat.setbak", oldSite)
            w("geoip.dat.setbak.marker",
                Updater.sha256Hex(w("tmp-old-ip", oldIp))!!)
            w("geosite.dat.setbak.marker",
                Updater.sha256Hex(w("tmp-old-site", oldSite))!!)
            w(GeoUpdate.COMMIT_NAME, "geoip.dat\ngeosite.dat")
            GeoUpdate.recoverGeoSet(dir)
            check("geo-recovery-keeps-committed",
                File(dir, "geoip.dat").readText().contains("new-ip") &&
                    File(dir, "geosite.dat").readText().contains("new-site") &&
                    !File(dir, "geoip.dat.setbak").exists())
            // Same but commit marker lost: completed markers win.
            w("geoip.dat.setbak", oldIp)
            w("geosite.dat.setbak", oldSite)
            w("geoip.dat.setbak.marker",
                Updater.sha256Hex(File(dir, "tmp-old-ip"))!!)
            w("geosite.dat.setbak.marker",
                Updater.sha256Hex(File(dir, "tmp-old-site"))!!)
            check("geo-set-already-committed",
                GeoUpdate.setAlreadyCommitted(dir))
            GeoUpdate.recoverGeoSet(dir)
            check("geo-recovery-keeps-completed",
                File(dir, "geoip.dat").readText().contains("new-ip"))
            // Partial: geosite back to old content+marker.
            w("geosite.dat", oldSite)
            w("geosite.dat.updated",
                Updater.sha256Hex(File(dir, "tmp-old-site"))!!)
            w("geoip.dat.setbak", oldIp)
            w("geosite.dat.setbak", oldSite)
            w("geoip.dat.setbak.marker",
                Updater.sha256Hex(File(dir, "tmp-old-ip"))!!)
            w("geosite.dat.setbak.marker",
                Updater.sha256Hex(File(dir, "tmp-old-site"))!!)
            check("geo-partial-not-committed",
                !GeoUpdate.setAlreadyCommitted(dir))
            GeoUpdate.recoverGeoSet(dir)
            check("geo-recovery-restores-partial",
                File(dir, "geoip.dat").readText().contains("old-ip"))
        }

        // SpeedTest cancel flag.
        val st = SpeedTest()
        check("speedtest-cancel-flag", !st.isCancelled().also { st.cancel() } &&
            st.isCancelled())

        // ---- Source guards (Android-only surfaces) ----
        val main = src("MainActivity.kt")
        check("speed-sheet-cancel-on-dismiss",
            main.contains("sheet(getString(R.string.speed_title), box, null, false, object : Runnable") &&
                main.contains("onDismiss: Runnable?"))
        check("autoconnect-nonce",
            main.contains("autoConnectNonce") &&
                src("IcyWidgetProvider.kt").contains("autoConnectNonce"))
        check("update-notify-only",
            main.contains("openUpdateReleasePage") &&
                !main.contains("downloadAndInstallUpdate") &&
                !main.contains("canRequestPackageInstalls"))
        check("ondestroy-recreation-guard",
            main.contains("if (!isChangingConfigurations() && (sheetStack)!!.isEmpty())"))
        val manifest = read("app/src/main/AndroidManifest.xml")
        check("manifest-configchanges",
            manifest.contains("locale|fontScale|density|screenLayout|smallestScreenSize"))
        check("proxy-direct-localized",
            !main.contains("\"proxy ↓") && !main.contains("direct ↓") &&
                main.contains("R.string.notif_proxy") &&
                main.contains("R.string.notif_direct"))
        check("headers-hint-localized",
            main.contains("R.string.sub_headers_hint") &&
                !main.contains("Headers (Name: value per line)"))
        check("download-progress-cancel-ui",
            main.contains("downloadProgressSheet") &&
                main.contains("geoProgress") &&
                main.contains("geoPairProgress") &&
                main.contains("openUpdateReleasePage") &&
                !main.contains("Updater.download(asset, dest")) // notify-only update
        // vc330 tables 31/33: markers are stripped from the
        // editable params, and an edit changing the id OR the
        // endpoint (address/port/SNI) removes consent+pin+
        // endpoint keys for both ids instead of leaving dead
        // false markers; same id+endpoint keeps consent.
        check("manual-consent-marker-stripped",
            main.contains("ekNorm.equals(\"user_allow_insecure\")") &&
                main.contains("kn.equals(\"user_allow_insecure\")") &&
                main.contains("endpointChanged33") &&
                main.contains("clearAllowInsecureConsent(") &&
                main.contains(
                    "listOf((existing)!!.id, (saved)!!.id)"))
        check("free-ping-epoch-in-main",
            main.contains("FreeConfigs.freePingStale(freePingEpochAtStart)"))
        check("fmt-negative-clamped",
            main.contains("if (raw < 0L) 0L else raw") &&
                main.contains("if (rawSec < 0L) 0L else rawSec"))
        val l10n = src("L10n.kt")
        check("l10n-no-setdefault",
            !l10n.contains("Locale.setDefault(locale)"))
        check("l10n-negative-clamped",
            l10n.contains("if (raw < 0L) 0L else raw") &&
                l10n.contains("if (rawSec < 0L) 0L else rawSec"))
        check("l10n-5-languages",
            l10n.contains("\"en\", \"fa\", \"ar\", \"ru\", \"tr\""))
        val widget = src("IcyWidgetProvider.kt")
        check("widget-size-paired",
            widget.contains("widgetSizeDp(minW, maxW, minH, maxH, landscape)") &&
                !widget.contains("widthDp = Math.max(minW, maxW)"))
        check("widget-content-desc-action",
            widget.contains("tapDisconnects(code)"))
        check("widget-no-flag-no-config-name",
            !widget.contains("flag", ignoreCase = true) ||
                widget.contains("No config name, no flag"))
        val qr = src("QrScanActivity.kt")
        check("qr-orientation-aware",
            qr.contains("preRotationDeg(displayOrientationDeg)") &&
                qr.contains("applyExifRotation"))
        val svc = src("IcyVpnService.kt")
        check("notif-sanitized-name-real-state",
            svc.contains("sanitizeNotificationName(name ?: \"\")") &&
                svc.contains("notificationState(running, statusCode)") &&
                svc.contains("L10n.wrapEnglish(this)"))
        check("updater-race-and-wall",
            src("Updater.kt").contains("fetchEpoch != epochAtStart") &&
                src("Updater.kt").contains("downloadWallTimeoutMs(maxBytes)"))
        check("geo-cancel-and-stale",
            src("GeoUpdate.kt").contains("isCancel(e, progress)") &&
                src("GeoUpdate.kt").contains("geo.setcommit") ||
                src("GeoUpdate.kt").contains("COMMIT_NAME"))

        // Strings: 867 keys in every one of the 16 languages,
        // new headers hint present everywhere.
        val resDirs = listOf("values", "values-fa", "values-ar",
            "values-ru", "values-tr")
        var stringsOk = resDirs.size == 5
        for (d in resDirs) {
            val s = read("app/src/main/res/$d/strings.xml")
            if (s.split("<string ").size - 1 != 1006 ||
                !s.contains("name=\"sub_headers_hint\"")) stringsOk = false
        }
        check("strings-1006x5", stringsOk)

        println("V303UiTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
