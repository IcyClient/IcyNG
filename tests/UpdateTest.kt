package com.ali.icyng

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files

/** Synthetic simple-update + geo pair + quota tests. No network. */
open class UpdateTest {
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
        internal @JvmStatic fun write(dir: File?, name: String?, content: String?): File? {
            var f: File? = File(dir, name)
            val `out`: FileOutputStream? = FileOutputStream(f)
            var __ex1: Throwable? = null
            try {
                (`out`)!!.write(((content)!!.toByteArray(charset("UTF-8")))!!)
            } catch (__t: Throwable) { __ex1 = __t; throw __t } finally {
                try { `out`?.close() } catch (__ce: Throwable) { if (__ex1 == null) throw __ce else __ex1!!.addSuppressed(__ce) }
            }
            return f
        }
        internal @JvmStatic fun read(f: File?): String? {
            return String((Files.readAllBytes((f)!!.toPath()))!!, charset("UTF-8"))
        }
        @JvmStatic fun main(args: Array<String?>?) {
            // --- simple update check: latest release parse + version compare
            var rel: Updater.Release? = Updater.parseRelease((("{\"tag_name\":\"v2.8.0\",\"body\":\"notes\",\"assets\":[" + "{\"name\":\"IcyNG-v2.8-arm64-v8a.apk\",") + "\"browser_download_url\":\"https://example.com/a.apk\",\"size\":10}]}"))
            check("latest release parsed", ("v2.8.0".equals((rel)!!.tag) && (((rel)!!.assets)!!.size == 1)))
            check("newer version detected", ((Updater.compareVersions((rel)!!.tag, "2.7") > 0) && (Updater.compareVersions("2.8", (rel)!!.tag) == 0)))
            check("asset picked by abi", (Updater.selectAsset(rel, "arm64-v8a") != null))
            // --- subscription quota math
            var sub: Subscription? = Subscription("https://example.com/sub")
            (sub)!!.uploadBytes = (25).toLong()
            (sub)!!.downloadBytes = (65).toLong()
            (sub)!!.totalBytes = (100).toLong()
            check("quota percent", (((sub)!!.quotaPercent() == 90) && (sub)!!.isQuotaLow()))
            check("quota remaining", ((sub)!!.remainingBytes() == (10).toLong()))
            (sub)!!.totalBytes = (0).toLong()
            check("quota unlimited unknown", ((sub)!!.quotaPercent() == -(1)))
            var now: Long = 1700000000L
            (sub)!!.expireAtSec = (now + (3 * 86400))
            check("days left + expiring soon", ((((sub)!!.daysLeft(now) == (3).toLong()) && (sub)!!.isExpiringSoon(now)) && !((sub)!!.isExpired(now))))
            (sub)!!.expireAtSec = (now - 86400)
            check("expired", ((sub)!!.isExpired(now) && ((sub)!!.daysLeft(now) < (0).toLong())))
            // --- geo pair transaction: bad second hash changes nothing
            var dir: File? = (Files.createTempDirectory("icyng-geo"))!!.toFile()
            write((dir)!!, "geoip.dat", "OLD-GEOIP")
            write((dir)!!, "geosite.dat", "OLD-GEOSITE")
            fun geoFix(vararg codes: String): String {
                var sb = StringBuilder()
                for (c in codes) { sb.append(10.toChar()); sb.append((c.length + 2).toChar()); sb.append(10.toChar()); sb.append(c.length.toChar()); sb.append(c) }
                return sb.toString()
            }
            var dl1: File? = write((dir)!!, "dl1", geoFix("NEW-GEOIP", "private", "ir"))
            var dl2: File? = write((dir)!!, "dl2", geoFix("NEW-GEOSITE", "category-ir", "category-ads-all", "category-porn"))
            var sha1: String? = Updater.sha256Hex(dl1)
            var sha2: String? = Updater.sha256Hex(dl2)
            check("pair bad hash refused", !(GeoUpdate.installGeoPair(dir, dl1, sha1, dl2, "0000000000000000000000000000000000000000000000000000000000000000")))
            check("pair bad hash untouched", ("OLD-GEOIP".equals(read(File(dir, "geoip.dat"))) && "OLD-GEOSITE".equals(read(File(dir, "geosite.dat")))))
            check("pair install ok", GeoUpdate.installGeoPair(dir, dl1, sha1, dl2, sha2))
            check("pair installed both", ((read(File(dir, "geoip.dat")))!!.contains("NEW-GEOIP") && (read(File(dir, "geosite.dat")))!!.contains("NEW-GEOSITE")))
            check("geo markers present", (GeoUpdate.isGeoUpdated(dir, "geoip.dat") && ((GeoUpdate.geoMarkerShort(dir, "geoip.dat"))!!.length == 8)))
            check("pair rollback ok", GeoUpdate.rollbackGeoPair(dir))
            check("pair rolled back both", (("OLD-GEOIP".equals(read(File(dir, "geoip.dat"))) && "OLD-GEOSITE".equals(read(File(dir, "geosite.dat")))) && !(GeoUpdate.isGeoUpdated(dir, "geoip.dat"))))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
