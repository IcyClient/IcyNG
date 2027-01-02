package com.ali.icyng

import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Simple geo data update (geoip/geosite pair): download with SHA-256
 * verification against the publisher checksum, atomic replace, and
 * rollback to the bundled copy. This is the only in-place data update;
 * native cores update with the app itself.
 */
class GeoUpdate {
    private constructor() {
    }
    // ------------------------------------------------------------ geo data
    /** Geo file sources (PattNG list). Default: Iran rules. */
    open class Source {
        @JvmField var id: String? = null
        @JvmField var label: String? = null
        @JvmField var base: String? = null
        internal constructor(id: String?, label: String?, base: String?) {
            this.id = id
            this.label = label
            this.base = base
        }
        open fun url(`file`: String?): String? {
            return (base + `file`)
        }
    }
    /** One snapshot record per file, created BEFORE any
     *  operation on that file (v3.04 audit): a failure
     *  mid-snapshot can no longer misalign restore indices. */
    internal class GeoSnapshot {
        @JvmField var name: String? = ""
        @JvmField var snapshot: File? = null
        @JvmField var hadTarget: Boolean = false
        @JvmField var oldMarker: String? = null
        @JvmField var snapshotted: Boolean = false
    }
    companion object {
        const val GEOIP_URL: String = "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat"
        const val GEOIP_SHA_URL: String = (GEOIP_URL + ".sha256sum")
        const val GEOSITE_URL: String = "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"
        const val GEOSITE_SHA_URL: String = (GEOSITE_URL + ".sha256sum")
        @JvmField val SOURCES: Array<GeoUpdate.Source?>? = arrayOf(GeoUpdate.Source("iran", "FDeghy/Iran-v2ray-rules", "https://github.com/FDeghy/Iran-v2ray-rules/releases/latest/download/"), GeoUpdate.Source("loyalsoldier", "Loyalsoldier/v2ray-rules-dat", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/"), GeoUpdate.Source("russia", "runetfreedom/russia-v2ray-rules-dat", "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/"))
        @JvmField val GEO_FILES: Array<String?>? = arrayOf("geosite.dat", "geoip.dat", "geoip-only-cn-private.dat", "psiphon_servers.dat")
        @JvmStatic fun sourceById(id: String?): GeoUpdate.Source? {
            __loop1@ for (src in (SOURCES)!!) {
                if (((src)!!.id)!!.equals(id)) {
                    return src
                }
            }
            return (SOURCES)!![0]
        }
        /** Download geoip+geosite (+cn-private when published) from the
             *  chosen source over HTTPS, verify published SHA-256 when the
             *  source provides one, install atomically. Returns files done. */
        /** User cancel must never be swallowed as an optional
             *  cn-private failure (audit v3.02). */
        internal @JvmStatic fun isCancel(e: Exception?, progress: Updater.Progress?): Boolean {
            return (progress != null && (progress)!!.isCancelled()) ||
                (e != null && "cancelled".equals((e)!!.message))
        }
        internal @JvmStatic fun checkCancelled(progress: Updater.Progress?) {
            if (progress != null && (progress)!!.isCancelled()) {
                throw Exception("cancelled")
            }
        }
        @JvmStatic fun updateFromSource(dir: File?, src: GeoUpdate.Source?, progress: Updater.Progress?): Int {
            synchronized(GeoUpdate::class.java) {
                // Stage + verify EVERY file before installing any: a later
                // checksum failure must not leave a half-updated set, and a
                // failed verification is an error, never silent success.
                var names: Array<String?>? = arrayOf("geoip.dat", "geosite.dat", "geoip-only-cn-private.dat")
                var staged: MutableList<String?>? = java.util.ArrayList<String?>()
                var shas: MutableMap<String?, String?>? = java.util.HashMap<String?, String?>()
                try {
                    __loop2@ for (name in (names)!!) {
                        checkCancelled(progress)
                        var dl: File? = File(dir, (name + ".download"))
                        // No stale staging file from an earlier
                        // cancelled/failed run may be verified or
                        // installed as if fresh (audit v3.02).
                        (dl)!!.delete()
                        var a: Updater.Asset? = Updater.Asset()
                        (a)!!.name = name
                        (a)!!.url = (src)!!.url(name)
                        try {
                            Updater.download(a, dl, progress, ((64L * 1024) * 1024))
                        } catch (e: Exception) {
                            if (isCancel(e, progress)) throw Exception("cancelled")
                            if ((name)!!.equals("geoip-only-cn-private.dat")) {
                                (dl)!!.delete()
                                continue@__loop2
                            }
                            throw (e)!!
                        }
                        if (((dl)!!.length() < 10240)) {
                            if ((name)!!.equals("geoip-only-cn-private.dat")) {
                                (dl)!!.delete()
                                continue@__loop2
                            }
                            throw Exception(("geo file too small: " + name))
                        }
                        var sha: String? = null
                        try {
                            sha = publishedSha(((src)!!.url(name) + ".sha256sum"), name)
                        } catch (e: Exception) {
                            if (isCancel(e, progress)) throw Exception("cancelled")
                            // cn-private is optional in every stage
                            // (audit v2.76): missing checksum must not
                            // block geoip/geosite installation.
                            if ((name)!!.equals("geoip-only-cn-private.dat")) {
                                (dl)!!.delete()
                                continue@__loop2
                            }
                            throw (e)!!
                        }
                        checkCancelled(progress)
                        if (!(Updater.verifySha256(dl, sha))) {
                            if ((name)!!.equals("geoip-only-cn-private.dat")) {
                                (dl)!!.delete()
                                continue@__loop2
                            }
                            throw Exception(("geo checksum mismatch: " + name))
                        }
                        (staged)!!.add(name)
                        (shas)!!.put(name, sha)
                    }
                    // Transactional set install (v2.56): sequential
                    // install left a half-updated set when a later file
                    // failed mid-install.
                    var dls: MutableList<File?>? = java.util.ArrayList<File?>()
                    var shaList: MutableList<String?>? = java.util.ArrayList<String?>()
                    __loop3@ for (name in (staged)!!) {
                        (dls)!!.add(File(dir, (name + ".download")))
                        (shaList)!!.add((shas)!!.`get`(name))
                    }
                    checkCancelled(progress)
                    if (!(installGeoSet(dir, staged, dls, shaList))) {
                        throw Exception("geo install failed")
                    }
                    var cnQuarantined = false
                    if (!((staged)!!.contains("geoip-only-cn-private.dat"))) {
                        // Source did not publish cn-private: a copy
                        // from a previous source must not mix with
                        // the new geoip/geosite set (audit v3.02),
                        // but it is user data: quarantine it beside
                        // the set instead of deleting it silently.
                        val cnFile = File(dir, "geoip-only-cn-private.dat")
                        if (cnFile.isFile()) {
                            var quarantine = File(dir,
                                "geoip-only-cn-private.dat.prev-source")
                            var suffix = 1
                            while (quarantine.exists()) {
                                suffix++
                                quarantine = File(dir,
                                    "geoip-only-cn-private.dat.prev-source." + suffix)
                            }
                            if (!cnFile.renameTo(quarantine)) {
                                // Reaudit 56: install already
                                // succeeded; a quarantine failure
                                // must not report it as failed.
                                // Copy+delete fallback; if that
                                // also fails the stale file stays
                                // for the next update to retry.
                                try {
                                    copy(cnFile, quarantine)
                                    if (cnFile.delete()) {
                                        cnQuarantined = true
                                    } else {
                                        quarantine.delete()
                                    }
                                } catch (ignored: Exception) {
                                    quarantine.delete()
                                }
                                if (!cnQuarantined) {
                                    return (staged)!!.size
                                }
                            }
                            val cnMarker = File(dir,
                                markerName("geoip-only-cn-private.dat"))
                            if (cnMarker.isFile()) {
                                cnMarker.renameTo(File(dir,
                                    quarantine.name + ".updated"))
                            }
                            syncDir(dir)
                            cnQuarantined = true
                        }
                    }
                    // Negative count = installed, but the previous
                    // cn-private was quarantined; caller must say so.
                    return if (cnQuarantined) -((staged)!!.size)
                        else (staged)!!.size
                } finally {
                    __loop4@ for (name in (names)!!) {
                        File(dir, (name + ".download")).delete()
                    }
                }
            }
        }
        /** Required routing categories must exist in the staged
             *  file (v2.79): a source without category-ir/ads/porn or
             *  geoip ir/private makes the core fail to start with the
             *  default Iran-direct toggle. Category codes are plain
             *  strings inside the protobuf .dat. */
        @JvmStatic fun hasRequiredGeoCategories(f: File?, name: String?): Boolean {
            var need: Array<String?>? = null
            if ("geosite.dat".equals(name)) {
                need = arrayOf("category-ir", "category-ads-all", "category-porn")
            } else if ("geoip.dat".equals(name)) {
                need = arrayOf("private", "ir")
            } else {
                return true
            }
            try {
                // batch7-18 adapted: stream the strict protobuf
                // parse entry-by-entry; never load a 64MB geo
                // file whole, and substring hits still do not
                // count as categories.
                var codes: MutableSet<String?>? = (f)!!.inputStream().buffered().use { inp ->
                    geoCategoryCodesStreaming(inp, (f)!!.length())
                }
                if (codes == null) return false
                for (n in (need)!!) {
                    if (!(codes)!!.contains(n)) return false
                }
                return true
            } catch (e: Exception) {
                return false
            }
        }
        /** Real protobuf parse (v3.04 audit): top-level repeated
         *  length-prefixed entries (field 1), each entry's field 1
         *  is the exact category/country code. Substring hits
         *  inside domain data no longer count; corrupt/truncated
         *  input returns null. */
        internal @JvmStatic fun geoCategoryCodes(data: ByteArray?): MutableSet<String?>? {
            if (data == null || (data)!!.isEmpty()) return null
            var codes: MutableSet<String?>? = java.util.HashSet<String?>()
            var pos: IntArray? = intArrayOf(0)
            while ((pos)!![0] < (data)!!.size) {
                var tag: Long = readVarint(data, pos, (data)!!.size) ?: return null
                var field: Long = tag ushr 3
                var wire: Int = (tag and 7L).toInt()
                if (field <= 0L) return null
                if (field == 1L && wire == 2) {
                    var len: Long = readVarint(data, pos, (data)!!.size) ?: return null
                    if (len < 0L || len > ((data)!!.size - (pos)!![0]).toLong()) return null
                    var entryEnd: Int = (pos)!![0] + len.toInt()
                    var code: String? = geoEntryCode(data, (pos)!![0], entryEnd) ?: return null
                    if (!(code)!!.isEmpty()) (codes)!!.add((code)!!.lowercase(java.util.Locale.ROOT))
                    (pos)!![0] = entryEnd
                } else {
                    if (!skipProtoField(data, pos, (data)!!.size, wire)) return null
                }
            }
            return if ((pos)!![0] == (data)!!.size) codes else null
        }
        /** Streaming twin of geoCategoryCodes: same strict
         *  corrupt/truncated -> null semantics, bounded memory
         *  (only the short category code is materialised). */
        private @JvmStatic fun geoCategoryCodesStreaming(inp: java.io.InputStream, fileLen: Long): MutableSet<String?>? {
            if (fileLen <= 0L) return null
            var codes: MutableSet<String?>? = java.util.HashSet<String?>()
            var consumed: LongArray? = longArrayOf(0L)
            while ((consumed)!![0] < fileLen) {
                var tag: Long = readVarintStream(inp, consumed, fileLen) ?: return null
                var field: Long = tag ushr 3
                var wire: Int = (tag and 7L).toInt()
                if (field <= 0L) return null
                if (field == 1L && wire == 2) {
                    var len: Long = readVarintStream(inp, consumed, fileLen) ?: return null
                    if (len < 0L || len > fileLen - (consumed)!![0]) return null
                    var entryEnd: Long = (consumed)!![0] + len
                    var code: String? = geoEntryCodeStream(inp, consumed, entryEnd) ?: return null
                    if ((consumed)!![0] != entryEnd) return null
                    if (!(code)!!.isEmpty()) (codes)!!.add((code)!!.lowercase(java.util.Locale.ROOT))
                } else {
                    if (!skipProtoFieldStream(inp, consumed, fileLen, wire)) return null
                }
            }
            return if ((consumed)!![0] == fileLen) codes else null
        }
        private @JvmStatic fun geoEntryCodeStream(inp: java.io.InputStream, consumed: LongArray?, end: Long): String? {
            var code: String? = ""
            while ((consumed)!![0] < end) {
                var tag: Long = readVarintStream(inp, consumed, end) ?: return null
                var field: Long = tag ushr 3
                var wire: Int = (tag and 7L).toInt()
                if (field <= 0L) return null
                if (field == 1L && wire == 2) {
                    var len: Long = readVarintStream(inp, consumed, end) ?: return null
                    // Category/country codes are short; a huge
                    // code field is corrupt input, not a reason
                    // to allocate it.
                    if (len < 0L || len > end - (consumed)!![0] || len > 65536L) return null
                    var buf = ByteArray(len.toInt())
                    var off: Int = 0
                    while (off < buf.size) {
                        var r: Int = inp.read(buf, off, buf.size - off)
                        if (r <= 0) return null
                        off += r
                        (consumed)!![0] += r.toLong()
                    }
                    code = String(buf, java.nio.charset.StandardCharsets.UTF_8)
                } else {
                    if (!skipProtoFieldStream(inp, consumed, end, wire)) return null
                }
            }
            return if ((consumed)!![0] == end) code else null
        }
        private @JvmStatic fun readVarintStream(inp: java.io.InputStream, consumed: LongArray?, end: Long): Long? {
            var result: Long = 0L
            var shift: Int = 0
            while (shift < 64) {
                if ((consumed)!![0] >= end) return null
                var b: Int = inp.read()
                if (b < 0) return null
                (consumed)!![0]++
                result = result or ((b and 0x7f).toLong() shl shift)
                if ((b and 0x80) == 0) return result
                shift += 7
            }
            return null
        }
        private @JvmStatic fun skipBytesStream(inp: java.io.InputStream, consumed: LongArray?, end: Long, n: Long): Boolean {
            if (n < 0L || n > end - (consumed)!![0]) return false
            var left: Long = n
            var buf = ByteArray(65536)
            while (left > 0L) {
                var want: Int = if (left > buf.size.toLong()) buf.size else left.toInt()
                var r: Int = inp.read(buf, 0, want)
                if (r <= 0) return false
                left -= r.toLong()
                (consumed)!![0] += r.toLong()
            }
            return true
        }
        private @JvmStatic fun skipProtoFieldStream(inp: java.io.InputStream, consumed: LongArray?, end: Long, wire: Int): Boolean {
            when (wire) {
                0 -> return readVarintStream(inp, consumed, end) != null
                1 -> return skipBytesStream(inp, consumed, end, 8L)
                2 -> {
                    var len: Long = readVarintStream(inp, consumed, end) ?: return false
                    return skipBytesStream(inp, consumed, end, len)
                }
                5 -> return skipBytesStream(inp, consumed, end, 4L)
                else -> return false
            }
        }
        private @JvmStatic fun geoEntryCode(data: ByteArray?, start: Int, end: Int): String? {
            var pos: IntArray? = intArrayOf(start)
            var code: String? = ""
            while ((pos)!![0] < end) {
                var tag: Long = readVarint(data, pos, end) ?: return null
                var field: Long = tag ushr 3
                var wire: Int = (tag and 7L).toInt()
                if (field <= 0L) return null
                if (field == 1L && wire == 2) {
                    var len: Long = readVarint(data, pos, end) ?: return null
                    if (len < 0L || len > (end - (pos)!![0]).toLong()) return null
                    code = String(data!!, (pos)!![0], len.toInt(), java.nio.charset.StandardCharsets.UTF_8)
                    (pos)!![0] += len.toInt()
                } else {
                    if (!skipProtoField(data, pos, end, wire)) return null
                }
            }
            return if ((pos)!![0] == end) code else null
        }
        private @JvmStatic fun readVarint(data: ByteArray?, pos: IntArray?, end: Int): Long? {
            var result: Long = 0L
            var shift: Int = 0
            while (shift < 64) {
                if ((pos)!![0] >= end) return null
                var b: Int = (data)!![(pos)!![0]].toInt() and 0xff
                (pos)!![0]++
                result = result or ((b and 0x7f).toLong() shl shift)
                if ((b and 0x80) == 0) return result
                shift += 7
            }
            return null
        }
        private @JvmStatic fun skipProtoField(data: ByteArray?, pos: IntArray?, end: Int, wire: Int): Boolean {
            when (wire) {
                0 -> return readVarint(data, pos, end) != null
                1 -> {
                    if (end - (pos)!![0] < 8) return false
                    (pos)!![0] += 8
                    return true
                }
                2 -> {
                    var len: Long = readVarint(data, pos, end) ?: return false
                    if (len < 0L || len > (end - (pos)!![0]).toLong()) return false
                    (pos)!![0] += len.toInt()
                    return true
                }
                5 -> {
                    if (end - (pos)!![0] < 4) return false
                    (pos)!![0] += 4
                    return true
                }
                else -> return false
            }
        }
        internal @JvmStatic fun markerName(name: String?): String? {
            return (name + ".updated")
        }
        internal @JvmStatic fun backupName(name: String?): String? {
            return (name + ".bundled.bak")
        }
        /**
             * Atomically install a verified geo file: verify hash, back up the
             * current (bundled) copy once, rename tmp over target, write marker
             * so asset extraction never overwrites the update.
             */
        @JvmStatic fun installGeo(dir: File?, name: String?, downloaded: File?, expectedSha256: String?): Boolean {
            synchronized(GeoUpdate::class.java) {
                if (!(Updater.verifySha256(downloaded, expectedSha256))) {
                    return false
                }
                var target: File? = File(dir, name)
                var backup: File? = File(dir, backupName(name))
                if (((target)!!.isFile() && !((backup)!!.exists()))) {
                    // Atomic backup (v2.56): a partial copy left a
                    // corrupt .bundled.bak that rollback then installed.
                    var bakTmp: File? = File(dir, (backupName(name) + ".tmp"))
                    copy(target, bakTmp)
                    if (!((bakTmp)!!.renameTo(backup))) {
                        (bakTmp)!!.delete()
                        throw Exception(("geo backup failed: " + name))
                    }
                }
                var tmp: File? = File(dir, (name + ".tmp"))
                copy(downloaded, tmp)
                // No copy-over fallback (v2.56): truncating the target
                // in place left a corrupt file on crash; same-dir
                // rename is atomic and must succeed or fail honestly.
                if (!((tmp)!!.renameTo(target))) {
                    (tmp)!!.delete()
                    throw Exception(("geo rename failed: " + name))
                }
                syncDir(dir)
                var markerTmp: File? = File(dir, (markerName(name) + ".tmp"))
                val `out`: FileOutputStream? = FileOutputStream(markerTmp)
                var __ex6: Throwable? = null
                try {
                    (`out`)!!.write(((expectedSha256)!!.toByteArray(charset("UTF-8")))!!)
                    ((`out`)!!.getFD())!!.sync()
                } catch (__t: Throwable) { __ex6 = __t; throw __t } finally {
                    try { `out`?.close() } catch (__ce: Throwable) { if (__ex6 == null) throw __ce else __ex6!!.addSuppressed(__ce) }
                }
                if (!((markerTmp)!!.renameTo(File(dir, markerName(name))))) {
                    (markerTmp)!!.delete()
                    throw Exception(("geo marker failed: " + name))
                }
                syncDir(dir)
                return true
            }
        }
        /** Roll back to the bundled geo copy; false when no backup exists. */
        /** Rollback gate (reaudit 55): only when an update
         *  is actually installed (marker present) and the
         *  bundled backup is non-empty. Without a marker
         *  the current file may be a newer manual import
         *  and rollback would silently downgrade it to the
         *  ancient bundled copy. */
        @JvmStatic fun rollbackAllowed(hasMarker: Boolean,
                backupLength: Long): Boolean =
            hasMarker && backupLength > 0L
        @JvmStatic fun rollbackGeo(dir: File?, name: String?): Boolean {
            synchronized(GeoUpdate::class.java) {
                var backup: File? = File(dir, backupName(name))
                var marker: String? = readMarker(dir, name)
                if (!rollbackAllowed(
                        !marker.isNullOrBlank(),
                        if ((backup)!!.isFile())
                            (backup)!!.length() else 0L)) {
                    return false
                }
                var target: File? = File(dir, name)
                var tmp: File? = File(dir, (name + ".tmp"))
                copy(backup, tmp)
                if (!((tmp)!!.renameTo(target))) {
                    (tmp)!!.delete()
                    throw Exception(("geo rollback rename failed: " + name))
                }
                syncDir(dir)
                File(dir, markerName(name)).delete()
                return true
            }
        }
        /**
             * Install geoip+geosite as a transactional pair: BOTH hashes are
             * verified before anything changes; if the second install fails the
             * first file is restored from its pre-update snapshot, so the pair
             * is never left half-updated (UPDATE-SPEC class D).
             */
        @JvmStatic fun installGeoPair(dir: File?, geoipDl: File?, geoipSha: String?, geositeDl: File?, geositeSha: String?): Boolean {
            synchronized(GeoUpdate::class.java) {
                // Both files snapshotted (v2.56): the old pair code only
                // snapshotted geoip, so a geosite marker-write failure
                // left geosite new + geoip old.
                return installGeoSet(dir, java.util.Arrays.asList("geoip.dat", "geosite.dat"), java.util.Arrays.asList(geoipDl, geositeDl), java.util.Arrays.asList(geoipSha, geositeSha))
            }
        }
        /**
             * Install a whole geo set transactionally (v2.56): every hash
             * is verified before anything changes; every target+marker is
             * snapshotted; if any install fails, ALL files are restored
             * to their pre-update state. Returns false (nothing changed)
             * on hash mismatch; throws after restoring on install error.
             */
        @JvmStatic fun installGeoSet(dir: File?, names: MutableList<String?>?, downloads: MutableList<File?>?, shas: MutableList<String?>?): Boolean {
            synchronized(GeoUpdate::class.java) {
                if (((((((names == null) || (downloads == null)) || (shas == null)) || ((names)!!.size != (downloads)!!.size)) || ((names)!!.size != (shas)!!.size)) || (names)!!.isEmpty())) {
                    return false
                }
                // Duplicate names would snapshot/restore the same
                // file twice with conflicting records: reject.
                if ((java.util.HashSet<String?>(names))!!.size != (names)!!.size) {
                    return false
                }
                var i____loop7: Int = 0
                __loop7@ while ((i____loop7 < (names)!!.size)) {
                    if (!(Updater.verifySha256((downloads)!!.`get`(i____loop7), (shas)!!.`get`(i____loop7)))) {
                        return false
                    }
                    if (!(hasRequiredGeoCategories((downloads)!!.`get`(i____loop7), (names)!!.`get`(i____loop7)))) {
                        return false
                    }
                    i____loop7++
                }
                var records: MutableList<GeoUpdate.GeoSnapshot?>? = java.util.ArrayList<GeoUpdate.GeoSnapshot?>()
                try {
                    __loop8@ for (name in (names)!!) {
                        var rec: GeoUpdate.GeoSnapshot? = GeoUpdate.GeoSnapshot()
                        (rec)!!.name = name
                        (rec)!!.snapshot = File(dir, (name + ".setbak"))
                        (rec)!!.hadTarget = File(dir, name).isFile()
                        (rec)!!.oldMarker = readMarker(dir, name)
                        // Record exists before any operation on
                        // this file, so restore always aligns.
                        (records)!!.add(rec)
                        var target: File? = File(dir, name)
                        var snapshot: File? = (rec)!!.snapshot
                        if ((rec)!!.hadTarget) {
                            var snapTmp: File? = File(dir, (name + ".setbak.tmp"))
                            copy(target, snapTmp)
                            if (!((snapTmp)!!.renameTo(snapshot))) {
                                (snapTmp)!!.delete()
                                throw Exception(("geo snapshot failed: " + name))
                            }
                        }
                        var markerSnapTmp: File? = File(dir, (name + ".setbak.marker.tmp"))
                        val `out`: FileOutputStream? = FileOutputStream(markerSnapTmp)
                        var __ex9: Throwable? = null
                        try {
                            (`out`)!!.write(((((if (((rec)!!.oldMarker == null)) "" else (rec)!!.oldMarker)))!!.toByteArray(charset("UTF-8")))!!)
                            ((`out`)!!.getFD())!!.sync()
                        } catch (__t: Throwable) { __ex9 = __t; throw __t } finally {
                            try { `out`?.close() } catch (__ce: Throwable) { if (__ex9 == null) throw __ce else __ex9!!.addSuppressed(__ce) }
                        }
                        if (!((markerSnapTmp)!!.renameTo(File(dir, (name + ".setbak.marker"))))) {
                            (markerSnapTmp)!!.delete()
                            throw Exception(("geo marker snapshot failed: " + name))
                        }
                        syncDir(dir)
                        (rec)!!.snapshotted = true
                    }
                    var i____loop10: Int = 0
                    __loop10@ while ((i____loop10 < (names)!!.size)) {
                        if (!(installGeo(dir, (names)!!.`get`(i____loop10), (downloads)!!.`get`(i____loop10), (shas)!!.`get`(i____loop10)))) {
                            restoreGeoSet(dir, records)
                            return false
                        }
                        i____loop10++
                    }
                    // Commit marker (audit v3.02): written only
                    // after EVERY file installed, before snapshot
                    // cleanup. A crash during cleanup then reads
                    // as committed, so recovery cleans snapshots
                    // instead of reverting a successful update.
                    writeCommitMarker(dir, names)
                    return true
                } catch (e: Exception) {
                    try {
                        restoreGeoSet(dir, records)
                    } catch (restoreFailed: Exception) {
                        // Keep snapshots for later recovery (v2.78).
                        (records)!!.clear()
                        (e)!!.addSuppressed(restoreFailed)
                    }
                    throw (e)!!
                } finally {
                    __loop11@ for (rec in (records)!!) {
                        var snapshot: File? = (rec)!!.snapshot
                        // Marker snapshot first (v2.82): a crash between
                        // deletions must not leave marker-without-data,
                        // which recovery would read as half-updated.
                        File((snapshot)!!.getParentFile(), (java.lang.String.valueOf((snapshot)!!.getName()) + ".marker")).delete()
                        (snapshot)!!.delete()
                        File((snapshot)!!.getParentFile(), (java.lang.String.valueOf((snapshot)!!.getName()) + ".tmp")).delete()
                        File((snapshot)!!.getParentFile(), (java.lang.String.valueOf((snapshot)!!.getName()) + ".marker.tmp")).delete()
                    }
                    // Commit marker last: if cleanup crashed
                    // before this, recovery still sees committed.
                    if (!(records)!!.isEmpty()) {
                        File(dir, COMMIT_NAME).delete()
                        syncDir(dir)
                    }
                }
            }
        }
        internal const val COMMIT_NAME: String = "geo.setcommit"
        /** QA-line name; same marker. The legacy QA file name
         *  ".geo-set.commit" is also honoured in recovery so a
         *  set installed by that line is never reverted. */
        internal @JvmStatic fun commitName(): String? = COMMIT_NAME
        internal const val LEGACY_COMMIT_NAME: String = ".geo-set.commit"
        private @JvmStatic fun writeCommitMarker(dir: File?, names: MutableList<String?>?) {
            var tmp: File? = File(dir, (COMMIT_NAME + ".tmp"))
            val `out`: FileOutputStream? = FileOutputStream(tmp)
            try {
                (`out`)!!.write(((names)!!.joinToString("\n")).toByteArray(charset("UTF-8")))
                ((`out`)!!.getFD())!!.sync()
            } finally {
                (`out`)!!.close()
            }
            if (!((tmp)!!.renameTo(File(dir, COMMIT_NAME)))) {
                (tmp)!!.delete()
                throw Exception("geo commit marker failed")
            }
            syncDir(dir)
        }
        /** True when every snapshotted file already carries its
             *  NEW marker matching its content (install completed
             *  for the whole set before a crash in cleanup). */
        internal @JvmStatic fun setAlreadyCommitted(dir: File?): Boolean {
            var any: Boolean = false
            for (name in (GEO_FILES)!!) {
                var snapshot: File? = File(dir, (name + ".setbak"))
                var markerSnap: File? = File(dir, (name + ".setbak.marker"))
                if (!((snapshot)!!.isFile()) && !((markerSnap)!!.isFile())) continue
                any = true
                var marker: String? = readMarker(dir, name)
                if (marker == null || (marker)!!.trim { it <= ' ' }.isEmpty()) return false
                var oldMarker: String? = null
                try {
                    if ((markerSnap)!!.isFile()) {
                        oldMarker = String(((markerSnap)!!.readBytes())!!, charset("UTF-8"))
                    }
                } catch (ignored: Exception) {
                    return false
                }
                if ((marker)!!.trim { it <= ' ' }.equals((oldMarker ?: "").trim { it <= ' ' })) return false
                if (!Updater.verifySha256(File(dir, name), (marker)!!.trim { it <= ' ' })) return false
            }
            return any
        }
        private @JvmStatic fun cleanSnapshots(dir: File?) {
            for (name in (GEO_FILES)!!) {
                File(dir, (name + ".setbak.marker")).delete()
                File(dir, (name + ".setbak")).delete()
                File(dir, (name + ".setbak.tmp")).delete()
                File(dir, (name + ".setbak.marker.tmp")).delete()
            }
            File(dir, COMMIT_NAME).delete()
            File(dir, (COMMIT_NAME + ".tmp")).delete()
            File(dir, LEGACY_COMMIT_NAME).delete()
            File(dir, (LEGACY_COMMIT_NAME + ".tmp")).delete()
            syncDir(dir)
        }
        private @JvmStatic fun restoreGeoSet(dir: File?, records: MutableList<GeoUpdate.GeoSnapshot?>?) {
            var first: Exception? = null
            for (rec in (records)!!) {
                // batch7-15: snapshot may have failed part-way;
                // only files whose snapshot completed are restored,
                // a file never snapshotted was never touched.
                if (!((rec)!!.snapshotted)) continue
                try {
                    restorePairFile(dir, (rec)!!.name, (rec)!!.snapshot, (rec)!!.hadTarget, (rec)!!.oldMarker)
                } catch (e: Exception) {
                    if (first == null) first = e
                }
            }
            if (first != null) throw (first)!!
        }
        private @JvmStatic fun readMarker(dir: File?, name: String?): String? {
            var m: File? = File(dir, markerName(name))
            if (!((m)!!.exists())) {
                return null
            }
            try {
                var buf: ByteArray? = ByteArray((Math.min((m)!!.length(), 256)).toInt())
                val `in`: InputStream? = FileInputStream(m)
                var __ex13: Throwable? = null
                try {
                    var n: Int = (`in`)!!.read(buf)
                    return (if ((n > 0)) String((buf)!!, 0, n, charset("UTF-8")) else "")
                } catch (__t: Throwable) { __ex13 = __t; throw __t } finally {
                    try { `in`?.close() } catch (__ce: Throwable) { if (__ex13 == null) throw __ce else __ex13!!.addSuppressed(__ce) }
                }
            } catch (e: Exception) {
                return null
            }
        }
        private @JvmStatic fun restorePairFile(dir: File?, name: String?, snapshot: File?, hadTarget: Boolean, oldMarker: String?) {
            var target: File? = File(dir, name)
            if ((hadTarget && (snapshot)!!.exists())) {
                var tmp: File? = File(dir, (name + ".tmp"))
                copy(snapshot, tmp)
                if (!((tmp)!!.renameTo(target))) {
                    (tmp)!!.delete()
                    throw Exception(("geo restore rename failed: " + name))
                }
                syncDir(dir)
            } else if (!(hadTarget)) {
                (target)!!.delete()
            }
            var marker: File? = File(dir, markerName(name))
            if ((oldMarker == null)) {
                (marker)!!.delete()
            } else {
                val `out`: FileOutputStream? = FileOutputStream(marker)
                var __ex14: Throwable? = null
                try {
                    (`out`)!!.write(((oldMarker)!!.toByteArray(charset("UTF-8")))!!)
                } catch (__t: Throwable) { __ex14 = __t; throw __t } finally {
                    try { `out`?.close() } catch (__ce: Throwable) { if (__ex14 == null) throw __ce else __ex14!!.addSuppressed(__ce) }
                }
            }
        }
        /** Roll back BOTH geo files; true only when both restored
             *  (v2.78: a half pair is inconsistent, never success). */
        @JvmStatic fun rollbackGeoPair(dir: File?): Boolean {
            synchronized(GeoUpdate::class.java) {
                // Precheck (v2.79): never half-roll-back when one backup
                // is missing; cn-private rolls back too when present.
                if ((!(File(dir, backupName("geoip.dat")).isFile()) || !(File(dir, backupName("geosite.dat")).isFile()))) {
                    return false
                }
                var a: Boolean = rollbackGeo(dir, "geoip.dat")
                var b: Boolean = rollbackGeo(dir, "geosite.dat")
                // batch7-16: cn-private rollback result counts too.
                var c: Boolean = true
                if (File(dir, backupName("geoip-only-cn-private.dat")).isFile()) {
                    c = rollbackGeo(dir, "geoip-only-cn-private.dat")
                }
                return (a && b && c)
            }
        }
        /** Short status: "updated <hash8>" per file, or "" when bundled. */
        @JvmStatic fun geoMarkerShort(dir: File?, name: String?): String? {
            var m: String? = readMarker(dir, name)
            if (((m == null) || (m)!!.isEmpty())) {
                return ""
            }
            return (if (((m)!!.length > 8)) (m)!!.substring(0, 8) else m)
        }
        /**
             * Download BOTH geo files to staging, verify BOTH published hashes,
             * then install as a transactional pair. Nothing is installed when
             * either download/hash fails.
             */
        @JvmStatic fun updateGeoPair(dir: File?, progress: Updater.Progress?): Boolean {
            synchronized(GeoUpdate::class.java) {
                checkCancelled(progress)
                var geoipSha: String? = publishedSha(GEOIP_SHA_URL, "geoip.dat")
                var geositeSha: String? = publishedSha(GEOSITE_SHA_URL, "dlc.dat")
                var geoipDl: File? = File(dir, "geoip.dat.download")
                var geositeDl: File? = File(dir, "geosite.dat.download")
                try {
                    var a1: Updater.Asset? = Updater.Asset()
                    (a1)!!.name = "geoip.dat"
                    (a1)!!.url = GEOIP_URL
                    (geoipDl)!!.delete()
                    Updater.download(a1, geoipDl, progress)
                    checkCancelled(progress)
                    var a2: Updater.Asset? = Updater.Asset()
                    (a2)!!.name = "geosite.dat"
                    (a2)!!.url = GEOSITE_URL
                    (geositeDl)!!.delete()
                    Updater.download(a2, geositeDl, progress)
                    checkCancelled(progress)
                    return installGeoPair(dir, geoipDl, geoipSha, geositeDl, geositeSha)
                } finally {
                    (geoipDl)!!.delete()
                    (geositeDl)!!.delete()
                }
            }
        }
        internal @JvmStatic fun publishedSha(shaUrl: String?, name: String?): String? {
            return publishedShaFromText(fetchText(shaUrl, 15000), name)
        }
        /** Parse a sums file (pure, JVM-tested). Exact basename match
             *  (audit v2.70): endsWith let "xgeoip.dat" shadow the real
             *  geoip.dat line, and a bare hash line won by position even
             *  in a multi-line file. A bare hash is trusted only when it
             *  is the ONLY non-empty line (single-file .sha256sum). */
        internal @JvmStatic fun publishedShaFromText(sums: String?, name: String?): String? {
            var single: String? = null
            var nonEmpty: Int = 0
            __loop15@ for (line in (java.util.regex.Pattern.compile("\n").split((sums)!!))!!) {
                var t: String = (line)!!.trim { it <= ' ' }
                if ((t)!!.isEmpty()) {
                    continue@__loop15
                }
                nonEmpty++
                var parts: Array<String?>? = java.util.regex.Pattern.compile("\\s+").split((t)!!)
                if ((((parts)!!.size >= 2) && ((parts)!![0])!!.matches(Regex("[0-9a-fA-F]{64}")))) {
                    var `file`: String? = ((parts)!![((parts)!!.size - 1)])!!.replace("*", "")
                    var slash: Int = Math.max((`file`)!!.lastIndexOf('/'), (`file`)!!.lastIndexOf('\\'))
                    if ((slash >= 0)) {
                        `file` = (`file`)!!.substring((slash + 1))
                    }
                    if ((`file`)!!.equals(name)) {
                        return (parts)!![0]
                    }
                }
                if ((((parts)!!.size == 1) && ((parts)!![0])!!.matches(Regex("[0-9a-fA-F]{64}")))) {
                    single = (parts)!![0]
                }
            }
            if (((single != null) && (nonEmpty == 1))) {
                return single
            }
            throw Exception(("no SHA-256 published for " + name))
        }
        /** Internal geo state files must never be replaced via
             *  the asset picker (audit v2.76). */
        @JvmStatic fun isInternalAssetName(name: String?): Boolean {
            if ((name == null)) {
                return true
            }
            var n: String? = (name)!!.lowercase(java.util.Locale.ROOT)
            return (n)!!.endsWith(".updated") || (n)!!.endsWith(".setbak") || (n)!!.endsWith(".setbak.marker") || (n)!!.endsWith(".bundled.bak") || (n)!!.endsWith(".download") || (n)!!.endsWith(".tmp") || (n)!!.endsWith(".import-tmp") || (n)!!.endsWith(".setcommit") || (n)!!.endsWith(".geo-set.commit")
        }
        /** After a manual geo import, write the marker for the
             *  imported file's own hash so extraction keeps it instead
             *  of overwriting with the bundled copy when a stale
             *  update marker exists (audit v2.76). */
        @JvmStatic fun markImportedGeo(dir: File?, name: String?): Boolean {
            synchronized(GeoUpdate::class.java) {
                try {
                    var target: File? = File(dir, name)
                    if (!((target)!!.isFile())) {
                        return false
                    }
                    var sha: String? = Updater.sha256Hex(target)
                    var marker: File? = File(dir, markerName(name))
                    var tmp: File? = File(dir, (markerName(name) + ".tmp"))
                    val `out`: FileOutputStream? = FileOutputStream(tmp)
                    var __ex16: Throwable? = null
                    try {
                        (`out`)!!.write(((((sha + "\n")))!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8))!!)
                        ((`out`)!!.getFD())!!.sync()
                    } catch (__t: Throwable) { __ex16 = __t; throw __t } finally {
                        try { `out`?.close() } catch (__ce: Throwable) { if (__ex16 == null) throw __ce else __ex16!!.addSuppressed(__ce) }
                    }
                    if (!((tmp)!!.renameTo(marker))) {
                        (tmp)!!.delete()
                        return false
                    }
                    syncDir(dir)
                    return true
                } catch (e: Exception) {
                    return false
                }
            }
        }
        // Verified-geo cache (v2.91 connect <1s): hashing both geo
        // files on EVERY connect cost hundreds of ms. Cache key is
        // path+length+mtime+marker; any change re-hashes, so a
        // deleted/corrupt/replaced file is still caught.
        private val GEO_VERIFIED: MutableMap<String?, Boolean?>? = java.util.concurrent.ConcurrentHashMap<String?, Boolean?>()
        @JvmStatic fun isGeoUpdated(dir: File?, name: String?): Boolean {
            // Marker must match the file hash (v2.56): existence
            // alone trusted a half-installed/corrupt update.
            var marker: String? = readMarker(dir, name)
            if (((marker == null) || ((marker)!!.trim { it <= ' ' })!!.isEmpty())) {
                return false
            }
            var target: File? = File(dir, name)
            if (!((target)!!.isFile())) {
                return false
            }
            // batch7-19: no length+mtime cache trust; a same-size
            // replacement must re-verify against the marker hash.
            var key: String = ((((((java.lang.String.valueOf((target)!!.getAbsolutePath()) + "|") + (target)!!.length()) + "|") + (target)!!.lastModified()) + "|") + (marker)!!.trim { it <= ' ' })
            var ok: Boolean = false
            try {
                ok = Updater.verifySha256(target, (marker)!!.trim { it <= ' ' })
            } catch (e: Exception) {
                ok = false
            }
            if (((GEO_VERIFIED)!!.size > 16)) {
                (GEO_VERIFIED)!!.clear()
            }
            (GEO_VERIFIED)!!.put(key, ok)
            return ok
        }
        internal @JvmStatic fun copy(from: File?, to: File?) {
            val `in`: InputStream? = FileInputStream(from)
            val `out`: FileOutputStream? = FileOutputStream(to)
            var __ex17: Throwable? = null
            try {
                var __ex18: Throwable? = null
                try {
                    var buf: ByteArray? = ByteArray(65536)
                    var n: Int = 0
                    __loop19@ while (((run { n = (`in`)!!.read(buf); n }) >= 0)) {
                        (`out`)!!.write((buf)!!, 0, n)
                    }
                    ((`out`)!!.getFD())!!.sync()
                } catch (__t: Throwable) { __ex18 = __t; throw __t } finally {
                    try { `out`?.close() } catch (__ce: Throwable) { if (__ex18 == null) throw __ce else __ex18!!.addSuppressed(__ce) }
                }
            } catch (__t: Throwable) { __ex17 = __t; throw __t } finally {
                try { `in`?.close() } catch (__ce: Throwable) { if (__ex17 == null) throw __ce else __ex17!!.addSuppressed(__ce) }
            }
        }
        /** Best-effort directory fsync so renames survive a crash. */
        internal @JvmStatic fun syncDir(dir: File?) {
            try {
                var fis: java.io.FileInputStream? = java.io.FileInputStream(dir)
                try {
                    ((fis)!!.getFD())!!.sync()
                } finally {
                    (fis)!!.close()
                }
            } catch (ignored: Exception) {
            }
        }
        /** Crash recovery (v2.56): a leftover .setbak means an
             *  install died mid-set; restore the complete old set.
             *  Called before geo assets are used. */
        @JvmStatic fun recoverGeoSet(dir: File?) {
            synchronized(GeoUpdate::class.java) {
                // Committed set (audit v3.02): explicit commit
                // marker, or every snapshotted file already
                // carrying its new verified marker, means the
                // update SUCCEEDED and only snapshot cleanup
                // was interrupted. Clean up; never revert it.
                // A genuinely partial set (some old, some new)
                // still restores the complete old set below.
                if (File(dir, COMMIT_NAME).isFile()
                    || File(dir, LEGACY_COMMIT_NAME).isFile()
                    || setAlreadyCommitted(dir)) {
                    cleanSnapshots(dir)
                    return
                }
                File(dir, (COMMIT_NAME + ".tmp")).delete()
                File(dir, (LEGACY_COMMIT_NAME + ".tmp")).delete()
                __loop20@ for (name in (GEO_FILES)!!) {
                    // A leftover .setbak.tmp is a partial snapshot from
                    // a crash mid-copy: delete, never install it.
                    File(dir, (name + ".setbak.tmp")).delete()
                    File(dir, (name + ".setbak.marker.tmp")).delete()
                    var snapshot: File? = File(dir, (name + ".setbak"))
                    if (!((snapshot)!!.isFile())) {
                        // Marker snapshot without data snapshot: the
                        // file did not exist before the install, so a
                        // crash mid-set must remove the newly installed
                        // file + restore old marker, not leave a
                        // half-updated set (audit v2.74).
                        var markerSnap0: File? = File(dir, (name + ".setbak.marker"))
                        if ((markerSnap0)!!.isFile()) {
                            File(dir, name).delete()
                            try {
                                var old: String? = String(((markerSnap0)!!.readBytes())!!, charset("UTF-8"))
                                var marker: File? = File(dir, markerName(name))
                                if ((old)!!.isEmpty()) {
                                    (marker)!!.delete()
                                } else {
                                    (marker)!!.writeBytes((old)!!.toByteArray(charset("UTF-8")))
                                }
                            } catch (ignored: Exception) {
                            }
                            (markerSnap0)!!.delete()
                        }
                        continue@__loop20
                    }
                    try {
                        var tmp: File? = File(dir, (name + ".tmp"))
                        copy(snapshot, tmp)
                        if ((tmp)!!.renameTo(File(dir, name))) {
                            (snapshot)!!.delete()
                            // Restore the marker that belongs to the
                            // restored data (audit v2.73), atomically;
                            // empty snapshot marker = no marker before.
                            var markerSnap: File? = File(dir, (name + ".setbak.marker"))
                            if ((markerSnap)!!.isFile()) {
                                var buf: ByteArray? = (markerSnap)!!.readBytes()
                                var old: String? = String((buf)!!, charset("UTF-8"))
                                var marker: File? = File(dir, markerName(name))
                                if ((old)!!.isEmpty()) {
                                    (marker)!!.delete()
                                } else {
                                    var markerTmp: File? = File(dir, (markerName(name) + ".tmp"))
                                    val `out`: FileOutputStream? = FileOutputStream(markerTmp)
                                    var __ex21: Throwable? = null
                                    try {
                                        (`out`)!!.write(((old)!!.toByteArray(charset("UTF-8")))!!)
                                        ((`out`)!!.getFD())!!.sync()
                                    } catch (__t: Throwable) { __ex21 = __t; throw __t } finally {
                                        try { `out`?.close() } catch (__ce: Throwable) { if (__ex21 == null) throw __ce else __ex21!!.addSuppressed(__ce) }
                                    }
                                    if (!((markerTmp)!!.renameTo(marker))) {
                                        (markerTmp)!!.delete()
                                    }
                                }
                                (markerSnap)!!.delete()
                            }
                            syncDir(dir)
                        } else {
                            (tmp)!!.delete()
                        }
                    } catch (ignored: Exception) {
                    }
                }
            }
        }
        /** Download + install one user asset (.dat from an
         *  https URL) into the geo asset dir. Internal geo
         *  names are refused by StoreData.userAssetError.
         *  When the asset carries a publisher SHA-256 it is
         *  verified against the download BEFORE install
         *  (mismatch deletes the download, keeps the old
         *  file, and throws user-asset-sha256-mismatch);
         *  otherwise the marker records the downloaded
         *  file's own SHA-256 (transport is https-only,
         *  redirects stay https, size capped, cancel
         *  honoured). */
        @JvmStatic fun downloadUserAsset(dir: File?,
                asset: StoreData.UserAsset?,
                progress: Updater.Progress?): Boolean {
            synchronized(GeoUpdate::class.java) {
                var err: String = StoreData.userAssetError(
                    asset?.name, asset?.url, asset?.sha256)
                if (err.isNotEmpty()) {
                    throw Exception(err)
                }
                if (Updater.fetchBlockedConnecting) {
                    throw Exception(
                        "fetch deferred while connecting")
                }
                var name: String = ((asset)!!.name)!!
                    .trim { it <= ' ' }
                var cur: String = ((asset)!!.url)!!
                    .trim { it <= ' ' }
                var downloaded: File? = File(dir,
                    name + ".download")
                try {
                    (downloaded)!!.delete()
                    var hop: Int = 0
                    var done: Boolean = false
                    while (!done) {
                        checkCancelled(progress)
                        if (Updater.fetchBlockedConnecting) {
                            throw Exception(
                                "fetch deferred while connecting")
                        }
                        // Every hop re-validated (reaudit 29):
                        // redirect targets were followed with
                        // only an https check.
                        var hopErr: String =
                            StoreData.userAssetError(
                                name, cur, asset?.sha256)
                        if (hopErr.isNotEmpty()) {
                            throw Exception(hopErr)
                        }
                        var writtenBox = longArrayOf(0L)
                        var totalBox = longArrayOf(-1L)
                        var status: Int
                        var location: String?
                        val outStream = FileOutputStream(downloaded)
                        try {
                            val sink = object :
                                    Health.SocksBodySink {
                                override fun write(buf: ByteArray?,
                                        off: Int, len: Int): Boolean {
                                    checkCancelled(progress)
                                    writtenBox[0] += len.toLong()
                                    if (writtenBox[0] >
                                            64L * 1024 * 1024) {
                                        throw Exception(
                                            "user asset too large")
                                    }
                                    outStream.write(buf, off, len)
                                    if (progress != null) {
                                        (progress)!!.onProgress(
                                            writtenBox[0],
                                            totalBox[0])
                                    }
                                    return true
                                }
                            }
                            var headers: MutableMap<String?,
                                    String?>? =
                                java.util.LinkedHashMap()
                            (headers)!!.put("User-Agent", "IcyNG")
                            var port: Int =
                                Updater.sessionSocksPort
                            if (port > 0) {
                                // Connected: ride session SOCKS
                                // (reaudit 29), never direct.
                                var head = Health.streamViaSocks(
                                    port,
                                    Updater.sessionSocksUser,
                                    Updater.sessionSocksPass,
                                    cur, headers, 120000,
                                    null, sink)
                                status = (head)!!.status
                                location = (head)!!.header(
                                    "location")
                                totalBox[0] = (head)!!.header(
                                    "content-length")
                                    ?.toLongOrNull() ?: -1L
                            } else {
                                var epochAtStart: Long =
                                    Updater.fetchEpoch
                                var u: URL? = URL(cur)
                                var conn: HttpURLConnection? =
                                    ((u)!!.openConnection()
                                        as HttpURLConnection?)
                                var cancelFetch: Runnable? =
                                    Health.registerDirectFetch(
                                        object : Runnable {
                                            override fun run() {
                                                try {
                                                    (conn)!!
                                                        .disconnect()
                                                } catch (
                                                    ignored: Throwable) {
                                                }
                                            }
                                        })
                                try {
                                    if (Updater
                                            .fetchBlockedConnecting
                                            || Updater
                                                .sessionSocksPort > 0
                                            || Updater.fetchEpoch
                                                != epochAtStart) {
                                        throw Exception(
                                            "fetch deferred " +
                                            "while connecting")
                                    }
                                    (conn)!!
                                        .instanceFollowRedirects =
                                        false
                                    (conn)!!.connectTimeout = 15000
                                    (conn)!!.readTimeout = 30000
                                    (conn)!!.setRequestProperty(
                                        "User-Agent", "IcyNG")
                                    status = (conn)!!.responseCode
                                    location = (conn)!!
                                        .getHeaderField("Location")
                                    totalBox[0] = (conn)!!
                                        .contentLengthLong
                                    if (status == 200) {
                                        (conn)!!.inputStream
                                            .use { inp ->
                                            var buf: ByteArray? =
                                                ByteArray(65536)
                                            while (true) {
                                                var n: Int =
                                                    inp.read(buf)
                                                if (n < 0) break
                                                if (Updater
                                                    .fetchEpoch
                                                    != epochAtStart) {
                                                    throw Exception(
                                                        "fetch " +
                                                        "deferred " +
                                                        "while " +
                                                        "connecting")
                                                }
                                                sink.write(buf, 0, n)
                                            }
                                        }
                                    }
                                } finally {
                                    Health.unregisterDirectFetch(
                                        cancelFetch)
                                    (conn)!!.disconnect()
                                }
                            }
                            outStream.fd.sync()
                        } finally {
                            outStream.close()
                        }
                        if (status in 300..399) {
                            if (location.isNullOrEmpty()
                                    || ++hop > 5) {
                                throw Exception(
                                    "user asset redirect")
                            }
                            cur = URL(URL(cur), location)
                                .toString()
                            (downloaded)!!.delete()
                            continue
                        }
                        if (status != 200) {
                            throw Exception(
                                "user asset HTTP " + status)
                        }
                        // Reaudit 28: truncated body is an
                        // error; temp file removed by finally.
                        if (!Updater.downloadComplete(
                                writtenBox[0], totalBox[0])) {
                            throw Exception(
                                "user asset incomplete: " +
                                writtenBox[0] + "/" +
                                totalBox[0])
                        }
                        if (writtenBox[0] <= 0) {
                            throw Exception("user asset empty")
                        }
                        done = true
                    }
                    checkCancelled(progress)
                    var expected: String = (asset?.sha256 ?: "")
                        .trim { it <= ' ' }
                        .lowercase(java.util.Locale.ROOT)
                    if (expected.isNotEmpty()) {
                        if (!Updater.verifySha256(
                                downloaded, expected)) {
                            (downloaded)!!.delete()
                            throw Exception(
                                "user-asset-sha256-mismatch")
                        }
                        return installGeo(dir, name, downloaded,
                            expected)
                    }
                    var sha: String? =
                        Updater.sha256Hex(downloaded)
                    return installGeo(dir, name, downloaded, sha)
                } finally {
                    (downloaded)!!.delete()
                }
            }
        }
        /** Download a geo file + its .sha256sum and install verified. */
        @JvmStatic fun updateGeo(dir: File?, name: String?, url: String?, shaUrl: String?, progress: Updater.Progress?): Boolean {
            synchronized(GeoUpdate::class.java) {
                checkCancelled(progress)
                var expected: String? = publishedSha(shaUrl, name)
                var asset: Updater.Asset? = Updater.Asset()
                (asset)!!.name = name
                (asset)!!.url = url
                var downloaded: File? = File(dir, (name + ".download"))
                try {
                    (downloaded)!!.delete()
                    Updater.download(asset, downloaded, progress)
                    checkCancelled(progress)
                    return installGeo(dir, name, downloaded, expected)
                } finally {
                    (downloaded)!!.delete()
                }
            }
        }
        internal @JvmStatic fun fetchText(url: String?, timeoutMs: Int): String? {
            var cur: String? = url
            var hop____loop22: Int = 0
            __loop22@ while ((hop____loop22 <= 5)) {
                Updater.githubRedirect(cur, 200, null)
                var r: Health.SocksHttpResponse? = Updater.fetchMaybeSocks(cur, null, timeoutMs, 65536)
                var next: String? = Updater.githubRedirect(cur, (r)!!.status, (r)!!.header("location"))
                if ((next != null)) {
                    cur = next
                    hop____loop22++
                    continue@__loop22
                }
                if (((r)!!.status != 200)) {
                    throw Exception(("HTTP " + (r)!!.status))
                }
                if ((((r)!!.body)!!.size >= 65536)) {
                    throw Exception("checksum too large")
                }
                return String(((r)!!.body)!!, charset("UTF-8"))
                hop____loop22++
            }
            throw Exception("too many redirects")
        }
    }
}
