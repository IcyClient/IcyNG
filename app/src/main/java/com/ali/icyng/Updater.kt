package com.ali.icyng

import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.security.MessageDigest
import java.util.ArrayList
import java.util.Locale

/**
 * Simple update check (original code): GitHub Releases of the
 * project repo (owner/name, user-editable). The check button does
 * a real fetch; never a fake "up to date".
 * Item 11 (notify-only): the app only checks and notifies;
 * tapping opens the official release page in the browser
 * (MainActivity.openUpdateReleasePage), never an asset URL.
 * It never downloads or installs an APK itself. (download /
 * SHA-256 helpers remain for geo/user asset updates via
 * GeoUpdate; they are not an app-update path. The update
 * dialog's openUpdateReleasePage only opens the release
 * page in the browser; nothing is downloaded or installed
 * in-app.)
 */
class Updater {
    private constructor() {
    }
    /** Fixed internal update repo (owner 2026-12-28): no repo
         *  field in the UI, never user-editable. */
    /** Web (not API) latest-release URL: the unauthenticated
         *  api.github.com endpoint rate-limits with HTTP 403
         *  (owner screenshot); github.com redirects to the tag. */
    /** Tag from a /releases/latest redirect Location, or "". */
    /** Highest-version tag from releases.atom (includes
         *  pre-releases). Feed order is by updated time, so an
         *  edited old release must not shadow a newer version
         *  (audit v2.56). */
    /** Highest VERSION tag (owner: GitHub update order must
         *  follow version order, not publish/edit time). Stable
         *  mode skips pre-release tags (containing '-'). */
    // Repo-scoped (audit v2.74): release notes linking
    // another repo's /releases/tag/v99 must not win.
    /** Assets from the expanded_assets HTML fragment. */
    // Only this tag's assets: a fragment mentioning
    // another release must not offer its APK.
    // Digest shown in the fragment after this asset's
    // link (before the next asset link) belongs to it.
    open class Release {
        @JvmField var tag: String? = ""
        @JvmField var name: String? = ""
        @JvmField var notes: String? = ""
        @JvmField var prerelease: Boolean = false
        @JvmField var draft: Boolean = false
        @JvmField var publishedAt: String? = ""
        @JvmField val assets: MutableList<Updater.Asset?>? = ArrayList<Updater.Asset?>()
    }
    open class Asset {
        @JvmField var name: String? = ""
        @JvmField var url: String? = ""
        @JvmField var size: Long = (0).toLong()
        @JvmField var digest: String? = ""
    }
    // "sha256:<hex>" when GitHub provides it
    interface Progress {
        fun onProgress(done: Long, total: Long)
        fun isCancelled(): Boolean
    }
    companion object {
        const val DEFAULT_REPO: String = "IcyClient/IcyNG"
        /** Release page for a tag (notify-only update opens
             *  this page in the browser, never an asset file). */
        @JvmStatic fun releasePageUrl(tag: String?): String? {
            var t: String = (tag ?: "").trim { it <= ' ' }
            return if (t.matches(Regex("[A-Za-z0-9._+-]+")))
                "https://github.com/" + DEFAULT_REPO + "/releases/tag/" + t
            else latestUrl()
        }
        @JvmStatic fun latestUrl(): String? {
            return (("https://github.com/" + DEFAULT_REPO) + "/releases/latest")
        }
        @JvmStatic fun atomUrl(): String? {
            return (("https://github.com/" + DEFAULT_REPO) + "/releases.atom")
        }
        @JvmStatic fun expandedAssetsUrl(tag: String?): String? {
            return ((("https://github.com/" + DEFAULT_REPO) + "/releases/expanded_assets/") + tag)
        }
        @JvmStatic fun tagFromLocation(location: String?): String? {
            if ((location == null)) {
                return ""
            }
            var marker: String? = "/releases/tag/"
            var i: Int = (location)!!.indexOf((marker)!!)
            if ((i < 0)) {
                return ""
            }
            var tag: String? = (location)!!.substring((i + (marker)!!.length))
            var cut: Int = (tag)!!.length
            __loop1@ for (c in charArrayOf('/', '?', '#')) {
                var j: Int = (tag)!!.indexOf(c)
                if (((j >= 0) && (j < cut))) {
                    cut = j
                }
            }
            tag = ((tag)!!.substring(0, cut))!!.trim { it <= ' ' }
            // v2.92 audit: path segment; '+' is literal, not space.
            tag = Profile.pctDecode(tag)
            return (if ((tag)!!.matches(Regex("[A-Za-z0-9._+-]+"))) tag else "")
        }
        @JvmStatic fun tagFromAtom(xml: String?): String? {
            return tagFromAtom(xml, true)
        }
        @JvmStatic fun tagFromAtom(xml: String?, includePrerelease: Boolean): String? {
            if ((xml == null)) {
                return ""
            }
            // Host-scoped too (qa v3.04): a notes link to
            // evil.example/<repo>/releases/tag/v99 in the feed
            // must not win over the real newest tag.
            var m: java.util.regex.Matcher? = (java.util.regex.Pattern.compile((("<link[^>]*href=\"https://github\\.com/" + java.util.regex.Pattern.quote(DEFAULT_REPO)) + "/releases/tag/([A-Za-z0-9._+-]+)\"")))!!.matcher(xml)
            var best: String? = ""
            __loop2@ while ((m)!!.find()) {
                var t: String? = (m)!!.group(1)
                if ((!(includePrerelease) && isPrereleaseTag(t))) {
                    continue@__loop2
                }
                if (((best)!!.isEmpty() || (compareVersions(t, best) > 0))) {
                    best = t
                }
            }
            return best
        }
        @JvmStatic fun parseExpandedAssets(html: String?, tag: String?): MutableList<Updater.Asset?>? {
            var `out`: MutableList<Updater.Asset?>? = ArrayList<Updater.Asset?>()
            if ((html == null)) {
                return `out`
            }
            var m: java.util.regex.Matcher? = (java.util.regex.Pattern.compile((("href=\"(/" + DEFAULT_REPO) + "/releases/download/[^\"]+)\"")))!!.matcher(html)
            var matches: MutableList<Array<Any?>?>? = ArrayList<Array<Any?>?>()
            while ((m)!!.find()) {
                (matches)!!.add(arrayOf((m)!!.group(1), (m)!!.start(), (m)!!.end()))
            }
            var seen: java.util.LinkedHashSet<String?>? = java.util.LinkedHashSet<String?>()
            for (idx in (matches)!!.indices) {
                var path: String? = (matches)!![idx]!![0] as String?
                // Exact tag segment (v3.04 audit): substring
                // matching let another tag's asset through.
                var seg: Array<String?>? = java.util.regex.Pattern.compile("/").split((path)!!, -1)
                // ["", owner, repo, releases, download, tag, file...]
                if ((seg)!!.size < 7) continue
                var pathTag: String? = Profile.pctDecode((seg)!![5])
                if (((tag != null) && !((tag)!!.isEmpty())) && !(pathTag)!!.equals(tag)) {
                    continue
                }
                if (!((seen)!!.add(path))) {
                    continue
                }
                var a: Updater.Asset? = Updater.Asset()
                (a)!!.url = ("https://github.com" + path)
                var name: String? = (path)!!.substring(((path)!!.lastIndexOf('/') + 1))
                name = Profile.pctDecode(name)
                (a)!!.name = name
                // Digest window ends at the NEXT asset href
                // (v3.04 audit): a later asset's digest must
                // never be attributed to this one.
                var mEnd: Int = (matches)!![idx]!![2] as Int
                var windowEnd: Int = if (idx + 1 < (matches)!!.size) (matches)!![idx + 1]!![1] as Int else (html)!!.length
                var window: String? = (html)!!.substring(mEnd, Math.min(windowEnd, mEnd + 4000))
                var dm: java.util.regex.Matcher? = (java.util.regex.Pattern.compile("(?i)sha256:([0-9a-f]{64})"))!!.matcher(window)
                if ((dm)!!.find()) {
                    (a)!!.digest = ("sha256:" + ((dm)!!.group(1))!!.lowercase(Locale.ROOT))
                }
                // fix5 F7: asset size from the same bounded
                // window (next asset's size must never be
                // attributed to this one); 0 = unknown and
                // the dialog omits the size line.
                (a)!!.size = parseExpandedAssetSize(window)
                (`out`)!!.add(a)
            }
            return `out`
        }
        /**
         * Size shown for one asset in the expanded_assets
         * fragment window (fix5 F7): exact "N Bytes" when
         * present, else the human "57.5 MB" form GitHub
         * renders (1024-based, so approximate). 0 when the
         * fragment carries no size; callers must treat 0 as
         * unknown, never display "0 B".
         */
        internal @JvmStatic fun parseExpandedAssetSize(window: String?): Long {
            if (window == null) return 0L
            var exact: java.util.regex.Matcher? =
                (java.util.regex.Pattern.compile(
                    "(?i)([0-9][0-9,]*)\\s*(?:bytes|byte)\\b"))!!.matcher(window)
            if ((exact)!!.find()) {
                return try {
                    java.lang.Long.parseLong(
                        ((exact)!!.group(1))!!.replace(",", ""))
                } catch (e: Exception) { 0L }
            }
            var human: java.util.regex.Matcher? =
                (java.util.regex.Pattern.compile(
                    "(?i)([0-9]+(?:\\.[0-9]+)?)\\s*(B|KB|MB|GB|TB|KiB|MiB|GiB|TiB)\\b"))!!.matcher(window)
            if (!((human)!!.find())) return 0L
            var value: Double = try {
                java.lang.Double.parseDouble((human)!!.group(1))
            } catch (e: Exception) { return 0L }
            var mult: Long = when (((human)!!.group(2))!!.lowercase(Locale.ROOT)) {
                "b" -> 1L
                "kb", "kib" -> 1024L
                "mb", "mib" -> 1024L * 1024L
                "gb", "gib" -> 1024L * 1024L * 1024L
                else -> 1024L * 1024L * 1024L * 1024L
            }
            return Math.round(value * mult.toDouble())
        }
        /** Compare dotted versions ("v2.1.0" > "2.0"); >0 when a newer.
         *  fix5 F9 (decision for Ali, no scheme invented here):
         *  update detection compares the release tag against
         *  versionName ONLY; versionCode is not consulted.
         *  Every published release MUST therefore bump
         *  versionName (and its tag must match), or installed
         *  users will never be notified of that release. */
        @JvmStatic fun compareVersions(a: String?, b: String?): Int {
            var va: LongArray? = parseVersion(a)
            var vb: LongArray? = parseVersion(b)
            var i____loop4: Int = 0
            __loop4@ while ((i____loop4 < Math.max((va)!!.size, (vb)!!.size))) {
                var x: Long = (if ((i____loop4 < (va)!!.size)) (va)!![i____loop4] else 0L)
                var y: Long = (if ((i____loop4 < (vb)!!.size)) (vb)!![i____loop4] else 0L)
                if ((x != y)) {
                    return java.lang.Long.compare(x, y)
                }
                i____loop4++
            }
            var aPre: Boolean = isPrereleaseTag(a)
            var bPre: Boolean = isPrereleaseTag(b)
            if ((aPre != bPre)) {
                return (if (aPre) -(1) else 1)
            }
            // release > prerelease
            if (aPre) {
                // beta2 < beta10, alpha < beta < rc (audit v2.56:
                // equal suffixes hid newer pre-releases).
                return comparePreSuffix(preSuffix(a), preSuffix(b))
            }
            return 0
        }
        /** Prerelease hyphen only before '+' build metadata (v2.84):
             *  v2.84+build-1 is a stable release, not a prerelease. */
        @JvmStatic fun isPrereleaseTag(v: String?): Boolean {
            if ((v == null)) {
                return false
            }
            var plus: Int = (v)!!.indexOf('+')
            var core: String? = (if ((plus < 0)) v else (v)!!.substring(0, plus))
            if ((core)!!.contains("-")) {
                return true
            }
            // v2.92 audit: no-dash rc/beta suffix (v2.93rc1) is a
            // prerelease, not a huge stable version.
            return ((core)!!.lowercase(Locale.ROOT))!!.matches(Regex(".*[0-9](alpha|beta|rc|preview|dev|snapshot)[0-9]*"))
        }
        internal @JvmStatic fun preSuffix(v: String?): String? {
            if ((v == null)) {
                return ""
            }
            var plus: Int = (v)!!.indexOf('+')
            var core: String? = (if ((plus < 0)) v else (v)!!.substring(0, plus))
            var d: Int = (core)!!.indexOf('-')
            if ((d >= 0)) {
                return ((core)!!.substring((d + 1)))!!.lowercase(Locale.ROOT)
            }
            var mm: java.util.regex.Matcher? = (java.util.regex.Pattern.compile("(?i)(alpha|beta|rc|preview|dev|snapshot)[0-9]*$"))!!.matcher(core)
            return (if ((mm)!!.find()) ((mm)!!.group(0))!!.lowercase(Locale.ROOT) else "")
        }
        internal @JvmStatic fun comparePreSuffix(a: String?, b: String?): Int {
            var pa: Array<String?>? = java.util.regex.Pattern.compile("[.-]").split((a)!!)
            var pb: Array<String?>? = java.util.regex.Pattern.compile("[.-]").split((b)!!)
            var i____loop5: Int = 0
            __loop5@ while ((i____loop5 < Math.max((pa)!!.size, (pb)!!.size))) {
                var x: String? = (if ((i____loop5 < (pa)!!.size)) (pa)!![i____loop5] else "")
                var y: String? = (if ((i____loop5 < (pb)!!.size)) (pb)!![i____loop5] else "")
                // Split alpha head / numeric tail: beta10 > beta2.
                var xa: String? = (x)!!.replace(Regex("[0-9]+\$"), "")
                var ya: String? = (y)!!.replace(Regex("[0-9]+\$"), "")
                var c: Int = (xa)!!.compareTo((ya)!!)
                if ((c != 0)) {
                    return (if ((c < 0)) -(1) else 1)
                }
                var xn: Int = Profile.parseInt((x)!!.substring((xa)!!.length))
                var yn: Int = Profile.parseInt((y)!!.substring((ya)!!.length))
                if ((xn != yn)) {
                    return java.lang.Integer.compare(xn, yn)
                }
                i____loop5++
            }
            return 0
        }
        internal @JvmStatic fun parseVersion(v: String?): LongArray? {
            if ((v == null)) {
                return LongArray(0)
            }
            var t: String = ((v)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            if ((t)!!.startsWith("v")) {
                t = (t)!!.substring(1)
            }
            var plus: Int = (t)!!.indexOf('+')
            if ((plus >= 0)) {
                t = (t)!!.substring(0, plus)
            }
            var dash: Int = (t)!!.indexOf('-')
            if ((dash >= 0)) {
                t = (t)!!.substring(0, dash)
            }
            var parts: Array<String?>? = java.util.regex.Pattern.compile("\\.").split((t)!!)
            var `out`: LongArray? = LongArray((parts)!!.size)
            var i____loop6: Int = 0
            __loop6@ while ((i____loop6 < (parts)!!.size)) {
                // Leading digits only: 93rc1 is 93, not 931.
                var lead: java.util.regex.Matcher? = (java.util.regex.Pattern.compile("^[0-9]+"))!!.matcher((parts)!![i____loop6])
                // Component beyond Long range saturates instead
                // of comparing as zero (batch11-32).
                (`out`)!![i____loop6] = (if ((lead)!!.find()) try {
                    Math.max(0L, java.lang.Long.parseLong((lead)!!.group(0)))
                } catch (e: Exception) { Long.MAX_VALUE } else 0L)
                i____loop6++
            }
            return `out`
        }
        /** Scheduled in-app check: due when never checked or the
             *  user-chosen interval (hours, clamped 1..720) has elapsed.
             *  Interval 0 = manual only. */
        @JvmStatic fun isDue(lastCheckMs: Long, nowMs: Long, intervalHours: Long): Boolean {
            if ((intervalHours <= (0).toLong())) {
                return false
            }
            var hours: Long = Math.max((1).toLong(), Math.min((720).toLong(), intervalHours))
            if ((lastCheckMs <= (0).toLong())) {
                return true
            }
            return ((nowMs - lastCheckMs) >= (hours * 3600000L))
        }
        /** Arm the next scheduled check from the stored
         *  interval; interval 0 cancels (manual only).
         *  Reflection only: Updater stays JVM-pure for tests,
         *  the receiver lives in UpdateAlarmReceiver.kt. */
        @JvmStatic fun nextCheckAtMs(lastCheckMs: Long,
                nowMs: Long, intervalHours: Long): Long {
            if (intervalHours <= 0L) return 0L
            val clamped = Math.max(1L, Math.min(720L, intervalHours))
            if (lastCheckMs <= 0L) return nowMs + 15L * 60000L
            val due = lastCheckMs + clamped * 3600000L
            return if (due <= nowMs) nowMs + 15L * 60000L else due
        }
        @JvmStatic fun downloadComplete(done: Long,
                total: Long): Boolean =
            total < 0L || done == total
        @JvmStatic fun scheduleNextCheck(ctx: Any?) {
            scheduleCheckAt(ctx, 0L)
        }
        /** Bounded retry delay after a failed alarm check
         *  (fix5 F3): min(interval, 6h), never the full
         *  interval; 0 when manual-only (interval <= 0), so
         *  a retry never resurrects a disabled schedule. */
        @JvmStatic fun retryDelayMs(intervalHours: Long): Long {
            if (intervalHours <= 0L) return 0L
            var clamped: Long = Math.max(1L, Math.min(720L, intervalHours))
            return Math.min(clamped, 6L) * 3600000L
        }
        /** Re-arm after a failed alarm check at
         *  now + retryDelayMs(interval) (fix5 F3). */
        @JvmStatic fun scheduleRetryCheck(ctx: Any?) {
            if (ctx == null) return
            try {
                val storeCls = Class.forName("com.ali.icyng.Store")
                val store = storeCls.getConstructor(
                    Class.forName("android.content.Context"))
                    .newInstance(ctx)
                val hours = storeCls.getMethod("getLong",
                    String::class.java, java.lang.Long.TYPE)
                    .invoke(store, "updateIntervalHours", 24L) as Long
                val delay = retryDelayMs(hours)
                if (delay <= 0L) {
                    scheduleCheckAt(ctx, 0L) // manual-only: cancels
                    return
                }
                scheduleCheckAt(ctx,
                    System.currentTimeMillis() + delay)
            } catch (ignored: Throwable) {
            }
        }
        /** overrideAtMs > 0 arms exactly there (retry);
         *  0 derives the next check from last+interval. */
        private @JvmStatic fun scheduleCheckAt(ctx: Any?, overrideAtMs: Long) {
            if (ctx == null) return
            try {
                val storeCls = Class.forName("com.ali.icyng.Store")
                val store = storeCls.getConstructor(
                    Class.forName("android.content.Context"))
                    .newInstance(ctx)
                fun getLong(k: String, d: Long): Long =
                    storeCls.getMethod("getLong", String::class.java,
                        java.lang.Long.TYPE).invoke(store, k, d) as Long
                val hours = getLong("updateIntervalHours", 24L)
                val ctxCls = Class.forName("android.content.Context")
                val am = ctxCls.getMethod("getSystemService",
                    String::class.java).invoke(ctx, "alarm") ?: return
                val intentCls = Class.forName("android.content.Intent")
                val intent = intentCls.getConstructor(ctxCls,
                    Class::class.java).newInstance(ctx,
                    Class.forName("com.ali.icyng.UpdateAlarmReceiver"))
                val piCls = Class.forName("android.app.PendingIntent")
                val pi = piCls.getMethod("getBroadcast", ctxCls,
                    Integer.TYPE, intentCls, Integer.TYPE)
                    .invoke(null, ctx, 30657, intent,
                        0x08000000 or 0x04000000) // UPDATE_CURRENT|IMMUTABLE
                val amCls = Class.forName("android.app.AlarmManager")
                if (hours <= 0L) {
                    amCls.getMethod("cancel", piCls).invoke(am, pi)
                    return
                }
                val clamped = Math.max(1L, Math.min(720L, hours))
                val last = getLong("lastUpdateCheckMs", 0L)
                var at = if (overrideAtMs > 0L) overrideAtMs
                    else if (last > 0L) last + clamped * 3600000L
                    else System.currentTimeMillis() + clamped * 3600000L
                if (at <= System.currentTimeMillis()) {
                    at = System.currentTimeMillis() + clamped * 3600000L // notify-only: no 1-minute retry loop
                }
                val sdk = Class.forName("android.os.Build\$VERSION")
                    .getField("SDK_INT").getInt(null)
                if (sdk >= 23) {
                    amCls.getMethod("setAndAllowWhileIdle",
                        Integer.TYPE, java.lang.Long.TYPE, piCls)
                        .invoke(am, 1, at, pi) // RTC item 28 non-critical
                } else {
                    amCls.getMethod("set", Integer.TYPE,
                        java.lang.Long.TYPE, piCls)
                        .invoke(am, 0, at, pi)
                }
            } catch (ignored: Throwable) {
            }
        }
        @JvmStatic fun isValidRepo(repo: String?): Boolean {
            if ((repo == null)) {
                return false
            }
            var r: String = (repo)!!.trim { it <= ' ' }
            if (!((r)!!.matches(Regex("[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+")))) {
                return false
            }
            var name: String? = (r)!!.substring(((r)!!.indexOf('/') + 1))
            return (!((name)!!.startsWith(".")) && !((name)!!.contains("..")))
        }
        /** Parse GitHub /releases/latest JSON (pure, unit-tested). */
        @JvmStatic fun parseRelease(json: String?): Updater.Release? {
            var r: Updater.Release? = Updater.Release()
            var root: MutableMap<String?, Any?>? = MiniJson.parseObject(json)
            (r)!!.tag = str((root)!!.`get`("tag_name"))
            (r)!!.name = str((root)!!.`get`("name"))
            (r)!!.notes = str((root)!!.`get`("body"))
            (r)!!.prerelease = (java.lang.Boolean.TRUE)!!.equals((root)!!.`get`("prerelease"))
            (r)!!.draft = (java.lang.Boolean.TRUE)!!.equals((root)!!.`get`("draft"))
            (r)!!.publishedAt = str((root)!!.`get`("published_at"))
            var assets: Any? = (root)!!.`get`("assets")
            if ((assets is MutableList<*>)) {
                __loop7@ for (o in (((assets) as MutableList<Any?>?))!!) {
                    if (!((o is MutableMap<*, *>))) {
                        continue@__loop7
                    }
                    var m: MutableMap<String?, Any?>? = ((o) as MutableMap<String?, Any?>?)
                    var a: Updater.Asset? = Updater.Asset()
                    (a)!!.name = str((m)!!.`get`("name"))
                    (a)!!.url = str((m)!!.`get`("browser_download_url"))
                    var size: Any? = (m)!!.`get`("size")
                    (a)!!.size = (if ((size is Number)) (((size) as Number?))!!.toLong() else (0).toLong())
                    (a)!!.digest = str((m)!!.`get`("digest"))
                    ((r)!!.assets)!!.add(a)
                }
            }
            return r
        }
        private @JvmStatic fun str(o: Any?): String? {
            return (if ((o == null)) "" else java.lang.String.valueOf(o))
        }
        /**
             * Pick the APK asset for this device ABI: exact ABI asset first
             * (arm64-v8a), then universal, then any .apk. Null when none.
             */
        /** Version embedded in an asset name (icyng-v2.76-...),
             *  or "" when the name carries none. */
        internal @JvmStatic fun assetVersion(name: String?): String? {
            if ((name == null)) {
                return ""
            }
            var m: java.util.regex.Matcher? = (java.util.regex.Pattern.compile("(?i)icyng-v([0-9]+(?:\\.[0-9]+)*)"))!!.matcher(name)
            return (if ((m)!!.find()) (m)!!.group(1) else "")
        }
        @JvmStatic fun selectAsset(r: Updater.Release?, abi: String?): Updater.Asset? {
            // Deterministic selection (v3.04 audit): exact ABI >
            // universal > plain; versioned same-tag > unversioned;
            // then name order. List order never decides.
            var tagVer: String = (if (((r)!!.tag == null)) "" else (((r)!!.tag)!!.trim { it <= ' ' })!!.replaceFirst(Regex("(?i)^v"), ""))
            var tagBase: String? = (java.util.regex.Pattern.compile("-").split((tagVer)!!, 2))!![0]
            var best: Updater.Asset? = null
            var bestRank: Int = Int.MAX_VALUE
            var bestVersioned: Int = Int.MAX_VALUE
            __loop8@ for (a in ((r)!!.assets)!!) {
                var n: String? = ((a)!!.name)!!.lowercase(Locale.ROOT)
                if (!((n)!!.endsWith(".apk"))) {
                    continue@__loop8
                }
                var av: String? = assetVersion((a)!!.name)
                if (((!((av)!!.isEmpty()) && (tagBase)!!.matches(Regex("[0-9]+(\\.[0-9]+)*"))) && (compareVersions(av, tagBase) != 0))) {
                    continue@__loop8
                }
                if (((((n)!!.contains("lite") || (n)!!.contains("extra")) || (n)!!.contains("unsigned")) || (n)!!.contains("debug"))) {
                    continue@__loop8
                }
                if (!((tagVer)!!.isEmpty()) && !isPrereleaseTag((r)!!.tag) && ((n)!!.matches(Regex(".*[-_.](alpha|beta|rc|preview)[0-9]*[-_.].*")) || (n)!!.matches(Regex(".*[0-9](alpha|beta|rc|preview)[0-9]*[-_.].*")))) {
                    continue@__loop8
                }
                var rank: Int = when {
                    ((abi != null) && abiToken(n, (abi)!!.lowercase(Locale.ROOT))) -> 0
                    abiToken(n, "universal") -> 1
                    // Plain: exact versioned name, or unversioned
                    // IcyNG.apk-style name with no ABI token.
                    (n)!!.matches(Regex("icyng-v[0-9]+(\\.[0-9]+)*(-(beta|alpha|rc|preview)[a-z0-9.]*)?\\.apk")) -> 2
                    (n)!!.matches(Regex("icyng(-v[0-9]+(\\.[0-9]+)*)?\\.apk")) -> 2
                    else -> continue@__loop8
                }
                var versioned: Int = if ((av)!!.isEmpty()) 1 else 0
                var better: Boolean = best == null || rank < bestRank ||
                    (rank == bestRank && versioned < bestVersioned) ||
                    (rank == bestRank && versioned == bestVersioned &&
                        ((a)!!.name)!!.lowercase(Locale.ROOT) < ((best)!!.name)!!.lowercase(Locale.ROOT))
                if (better) {
                    best = a
                    bestRank = rank
                    bestVersioned = versioned
                }
            }
            return best
        }
        /** Installed variant from nativeLibraryDir (.../lib/arm64-v8a
             *  or .../lib/arm64). "" = universal/unknown. */
        @JvmStatic fun installedVariant(nativeLibDir: String?): String? {
            if ((nativeLibDir == null)) {
                return ""
            }
            var d: String? = (nativeLibDir)!!.lowercase(Locale.ROOT)
            if (((d)!!.endsWith("arm64-v8a") || (d)!!.endsWith("/arm64"))) {
                return "arm64-v8a"
            }
            if (((d)!!.endsWith("armeabi-v7a") || (d)!!.endsWith("/arm"))) {
                return "armeabi-v7a"
            }
            if ((d)!!.endsWith("x86_64")) {
                return "x86_64"
            }
            if ((d)!!.endsWith("/x86")) {
                return "x86"
            }
            return ""
        }
        /** Same variant as installed first (owner v2.60: detect
             *  which version/ABI is installed and update that one),
             *  then device ABIs in order, then universal. */
        @JvmStatic fun selectAssetForInstalled(r: Updater.Release?, installedAbi: String?, deviceAbis: Array<String?>?): Updater.Asset? {
            if (((installedAbi != null) && !((installedAbi)!!.isEmpty()))) {
                var a: Updater.Asset? = selectAsset(r, installedAbi)
                // selectAsset falls back to universal; accept only
                // exact installed-ABI hit here.
                if (((a != null) && abiToken(((a)!!.name)!!.lowercase(Locale.ROOT), (installedAbi)!!.lowercase(Locale.ROOT)))) {
                    return a
                }
            }
            if ((deviceAbis != null)) {
                __loop9@ for (abi in (deviceAbis)!!) {
                    var a: Updater.Asset? = selectAsset(r, abi)
                    if (((a != null) && abiToken(((a)!!.name)!!.lowercase(Locale.ROOT), (abi)!!.lowercase(Locale.ROOT)))) {
                        return a
                    }
                }
            }
            return selectAsset(r, "")
        }
        /** Token match so x86 never matches an x86_64 asset;
             *  mixed separators (-arm64-v8a_) match too (audit v2.62). */
        internal @JvmStatic fun abiToken(name: String?, abi: String?): Boolean {
            if ((((name == null) || (abi == null)) || (abi)!!.isEmpty())) {
                return false
            }
            // Uniform ABI separators (v3.04 audit): arm64_v8a,
            // arm64-v8a and arm64.v8a are the same token; x86
            // still never matches x86_64/x86-64.
            var n: String? = ((name)!!.lowercase(Locale.ROOT))!!.replace('_', '-').replace('.', '-')
            var a: String? = ((abi)!!.lowercase(Locale.ROOT))!!.replace('_', '-').replace('.', '-')
            return ((java.util.regex.Pattern.compile((("(?<![a-z0-9])" + java.util.regex.Pattern.quote(a)) + "(?![a-z0-9]|-64(?![a-z0-9]))")))!!.matcher(n))!!.find()
        }
        @JvmStatic fun sha256Hex(f: File?): String? {
            var md: MessageDigest? = MessageDigest.getInstance("SHA-256")
            val `in`: InputStream? = FileInputStream(f)
            var __ex11: Throwable? = null
            try {
                var buf: ByteArray? = ByteArray(65536)
                var n: Int = 0
                __loop12@ while (((run { n = (`in`)!!.read(buf); n }) >= 0)) {
                    (md)!!.update(buf, 0, n)
                }
            } catch (__t: Throwable) { __ex11 = __t; throw __t } finally {
                try { `in`?.close() } catch (__ce: Throwable) { if (__ex11 == null) throw __ce else __ex11!!.addSuppressed(__ce) }
            }
            var sb: StringBuilder? = StringBuilder()
            __loop13@ for (b in ((md)!!.digest())!!) {
                (sb)!!.append(java.lang.String.format(java.util.Locale.ROOT, "%02x", ((b).toInt() and 0xff)))
            }
            return (sb)!!.toString()
        }
        @JvmStatic fun verifySha256(f: File?, expectedHex: String?): Boolean {
            if (((expectedHex == null) || (expectedHex)!!.isEmpty())) {
                return false
            }
            return (sha256Hex(f))!!.equals((expectedHex)!!.trim { it <= ' ' }, true)
        }
        /** SHA-256 hex of a signing certificate (DER bytes). */
        @JvmStatic fun certSha256Hex(certDer: ByteArray?): String? {
            if (((certDer == null) || ((certDer)!!.size == 0))) {
                return ""
            }
            var md: MessageDigest? = MessageDigest.getInstance("SHA-256")
            var sb: StringBuilder? = StringBuilder()
            __loop14@ for (b in ((md)!!.digest(certDer))!!) {
                (sb)!!.append(java.lang.String.format(java.util.Locale.ROOT, "%02x", ((b).toInt() and 0xff)))
            }
            return (sb)!!.toString()
        }
        /** Own package bypasses TUN: ride the live session SOCKS
             *  when connected so update/geo fetches do not leak the
             *  real IP/DNS mid-session (audit v2.33). */
        /** Set by IcyVpnService while CONNECTED (0 = direct).
             *  Kept here so this class stays pure-JVM testable. */
        @Volatile @JvmField var sessionSocksPort: Int = 0
        /** Ephemeral loopback pair for the session SOCKS (never
             *  logged; cleared with the port on teardown). */
        @Volatile @JvmField var sessionSocksUser: String? = ""
        @Volatile @JvmField var sessionSocksPass: String? = ""
        /** True while a VPN session is Connecting/Reconnecting: own
             *  package bypasses TUN, so a direct fetch would leak the
             *  real IP/DNS before the tunnel is proven (audit v2.38). */
        @Volatile @JvmField var fetchBlockedConnecting: Boolean = false
        /** Bumped on every fetch-gate transition (connecting /
             *  connected-with-SOCKS / idle). A direct fetch captures
             *  it before opening a connection and aborts if it
             *  changes, closing the race where connecting started
             *  AND finished (gate back to unblocked, SOCKS port
             *  set) between the gate check and the direct connect,
             *  leaking real IP/DNS mid-session (audit v3.02). */
        @Volatile @JvmField var fetchEpoch: Long = 0L
        @JvmStatic fun noteFetchGateChanged() {
            synchronized(Updater::class.java) { fetchEpoch++ }
        }
        /** Wall-clock cap for one download hop (audit v3.02):
             *  SOCKS/direct downloads had only a 30s stall timeout,
             *  so a slow-drip peer held the download (and its UI)
             *  forever. Sized for a very slow tunnel, bounded. */
        /** QA-line wall cap (audit v3.02): 64 KiB/s sustained,
         *  10min..2h. downloadWallTimeoutMs below is the cap
         *  the download path enforces across redirect hops. */
        internal @JvmStatic fun downloadDeadlineMs(maxBytes: Long): Int {
            var secs: Long = Math.max(600L, Math.min(7200L,
                Math.max(0L, maxBytes) / (64L * 1024L)))
            return (secs * 1000L).toInt()
        }
        @JvmStatic fun downloadWallTimeoutMs(maxBytes: Long): Long {
            var bySize: Long = if (maxBytes <= 0L) 600000L
                else (maxBytes / 32768L) * 1000L + 120000L
            return Math.max(300000L, Math.min(3600000L, bySize))
        }
        /** Pure fetch-gate decision (audit v2.39): while Connecting,
             *  fetch must defer; connected uses SOCKS; idle goes direct. */
        @JvmStatic fun fetchDecision(connecting: Boolean, socksPort: Int): String? {
            if (connecting) {
                return "defer"
            }
            return (if ((socksPort > 0)) "socks" else "direct")
        }
        internal @JvmStatic fun openMaybeProxy(url: URL?): HttpURLConnection? {
            if (fetchBlockedConnecting) {
                throw Exception("fetch deferred while connecting")
            }
            if ((sessionSocksPort > 0)) {
                // Connected: never java.net.Proxy (local DNS +
                // no ephemeral auth). Callers use fetchMaybeSocks.
                throw Exception("use socks fetch while connected")
            }
            return (((url)!!.openConnection()) as HttpURLConnection?)
        }
        /** GET with redirect handling done by caller; connected
             *  state rides the session SOCKS in domain form with the
             *  ephemeral pair, idle state is a plain direct fetch. */
        /** fix7 U-c: a close-delimited direct body that
         *  ends before its declared Content-Length is
         *  truncated, never success. Unknown/negative
         *  length cannot be judged here (chunked framing
         *  is enforced by the platform stream). */
        internal @JvmStatic fun bodyCompleteForContentLength(
                receivedBytes: Int,
                contentLength: Long): Boolean {
            return contentLength < 0L ||
                receivedBytes.toLong() >= contentLength
        }
        internal @JvmStatic fun fetchMaybeSocks(url: String?, headers: MutableMap<String?, String?>?, timeoutMs: Int, maxBodyBytes: Int): Health.SocksHttpResponse? {
            if (fetchBlockedConnecting) {
                throw Exception("fetch deferred while connecting")
            }
            var port: Int = sessionSocksPort
            if ((port > 0)) {
                return Health.fetchViaSocks(port, sessionSocksUser, sessionSocksPass, url, headers, timeoutMs, maxBodyBytes)
            }
            var epochAtStart: Long = fetchEpoch
            // Wall deadline for the direct body read (qa
            // v3.02): read timeout alone lets a slow drip
            // hold the fetch forever.
            var fetchDeadlineMs: Long = System.currentTimeMillis() +
                Math.max(1000, timeoutMs).toLong() * 4L
            var directCancelled: BooleanArray? = booleanArrayOf(false)
            var c: HttpURLConnection? = ((URL(url).openConnection()) as HttpURLConnection?)
            var cancelFetch: Runnable? = Health.registerDirectFetch(object : Runnable { override fun run() { run __lam15@{
                (directCancelled)!![0] = true // flag first: disconnect() before connect does not stop getResponseCode()
                try {
                    (c)!!.disconnect()
                } catch (ignored: Throwable) {
                }
            } } })
            if (fetchBlockedConnecting || sessionSocksPort > 0 || fetchEpoch != epochAtStart || (directCancelled)!![0]) {
                Health.unregisterDirectFetch(cancelFetch)
                (c)!!.disconnect()
                throw Exception("fetch deferred while connecting")
            }
            (c)!!.setInstanceFollowRedirects(false)
            (c)!!.setConnectTimeout(timeoutMs)
            (c)!!.setReadTimeout(timeoutMs)
            if ((headers != null)) {
                __loop16@ for (e in ((headers)!!.entries)!!) {
                    var hk: String? = (e)!!.key
                    if (hk == null ||
                            (hk)!!.equals("content-length",
                                true) ||
                            (hk)!!.equals("transfer-encoding",
                                true) ||
                            (hk)!!.equals("host", true) ||
                            (hk)!!.equals("connection", true)) {
                        continue@__loop16
                    }
                    (c)!!.setRequestProperty(hk, (e)!!.value)
                }
            }
            try {
                if ((directCancelled)!![0] || fetchEpoch != epochAtStart) {
                    throw Exception("fetch deferred while connecting")
                }
                var code: Int = (c)!!.getResponseCode()
                var rh: MutableMap<String?, String?>? = java.util.LinkedHashMap<String?, String?>()
                __loop17@ for (e in (((c)!!.getHeaderFields())!!.entries)!!) {
                    if (((((e)!!.key != null) && ((e)!!.value != null)) && !(((e)!!.value)!!.isEmpty()))) {
                        (rh)!!.put(((e)!!.key)!!.lowercase(Locale.ROOT), ((e)!!.value)!!.`get`(0))
                    }
                }
                var buf: java.io.ByteArrayOutputStream? = java.io.ByteArrayOutputStream()
                if (((code >= 200) && (code < 300))) {
                    val `in`: InputStream? = (c)!!.getInputStream()
                    var __ex18: Throwable? = null
                    try {
                        var chunk: ByteArray? = ByteArray(16384)
                        var n: Int = 0
                        __loop19@ while (((run { n = (`in`)!!.read(chunk); n }) >= 0)) {
                            if (System.currentTimeMillis() > fetchDeadlineMs) {
                                throw java.io.IOException("fetch deadline")
                            }
                            if ((directCancelled)!![0] || fetchEpoch != epochAtStart) {
                                throw Exception("fetch deferred while connecting")
                            }
                            var room: Int = (maxBodyBytes - (buf)!!.size())
                            if ((n > room)) {
                                throw java.io.IOException("body too large")
                            }
                            (buf)!!.write((chunk)!!, 0, n)
                        }
                    } catch (__t: Throwable) { __ex18 = __t; throw __t } finally {
                        try { `in`?.close() } catch (__ce: Throwable) { if (__ex18 == null) throw __ce else __ex18!!.addSuppressed(__ce) }
                    }
                }
                // fix7 U-c: partial direct body. A server
                // (or middlebox) that closes early surfaces
                // as clean EOF; when Content-Length was
                // declared (and no content-encoding makes
                // the wire length incomparable), fewer
                // bytes than declared is a truncated body,
                // not success. Direct DNS resolution inside
                // connect/getResponseCode is not
                // interruptible by the watchdog disconnect;
                // the alarm's bounded-retry pre-arm is the
                // mitigation for a hang there.
                if (code >= 200 && code < 300 && code != 204) {
                    var encoding: String? =
                        (rh)!!["content-encoding"]
                    if (encoding == null ||
                            encoding.equals("identity", true)) {
                        var declared: Long =
                            (rh)!!["content-length"]
                                ?.toLongOrNull() ?: -1L
                        if (!bodyCompleteForContentLength(
                                (buf)!!.size(), declared)) {
                            throw java.io.IOException(
                                "truncated body: " +
                                    (buf)!!.size() + " of " +
                                    declared + " bytes")
                        }
                    }
                }
                // A watchdog disconnect can surface as a
                // clean EOF: never return a truncated body
                // as success past the deadline (fix6 U1).
                if (System.currentTimeMillis() >
                            fetchDeadlineMs) {
                    throw java.io.IOException("fetch deadline")
                }
                if ((directCancelled)!![0] ||
                        fetchEpoch != epochAtStart) {
                    throw Exception(
                        "fetch deferred while connecting")
                }
                return Health.SocksHttpResponse(code, rh, (buf)!!.toByteArray())
            } finally {
                Health.unregisterDirectFetch(cancelFetch)
                (c)!!.disconnect()
            }
        }
        /** Fetch latest release from the fixed repo via github.com
             *  web endpoints (no api.github.com, so no 403 rate limit).
             *  Pre-release mode reads releases.atom (newest overall);
             *  stable mode follows the /releases/latest redirect tag.
             *  Throws with a readable message on failure; a repo with
             *  no release yet is an honest error, never fake latest. */
        @JvmStatic fun fetchLatest(includePrerelease: Boolean, timeoutMs: Int): Updater.Release? {
            var headers: MutableMap<String?, String?>? = java.util.LinkedHashMap<String?, String?>()
            (headers)!!.put("User-Agent", "IcyNG-Updater")
            // One wall-clock deadline for the whole fetchLatest
            // (v3.04 audit), shared by every hop below.
            var deadlineMs: Long = System.currentTimeMillis() + Math.max(1, timeoutMs).toLong()
            fun remainingMs(): Int {
                var left: Long = deadlineMs - System.currentTimeMillis()
                if (left <= 0L) throw Exception("fetch timed out")
                return Math.min(left, Int.MAX_VALUE.toLong()).toInt()
            }
            var tag: String? = ""
            run {
                // Version order, not publish order (owner): read the
                // feed and pick the highest version tag in both
                // modes; /releases/latest is by creation date and
                // an older version published later would win.
                // fix5 F5: in stable mode an atom failure (HTTP
                // error or thrown fetch) falls through to the
                // /releases/latest redirect below instead of
                // failing the whole check; pre-release mode has
                // no redirect equivalent and stays honest-error.
                try {
                    var r: Health.SocksHttpResponse? = fetchMaybeSocks(atomUrl(), headers, remainingMs(), ((2 * 1024) * 1024))
                    if (((r)!!.status == 200)) {
                        tag = tagFromAtom(String(((r)!!.body)!!, charset("UTF-8")), includePrerelease)
                    } else if (((r)!!.status != 404)) { // batch7-24
                        if (includePrerelease) {
                            throw Exception(("GitHub HTTP " + (r)!!.status))
                        }
                        // stable: tag stays "" -> latest redirect
                    }
                } catch (e: Exception) {
                    if (includePrerelease) throw e
                    tag = ""
                }
            }
            if (((tag)!!.isEmpty() && !(includePrerelease))) {
                var r: Health.SocksHttpResponse? = fetchMaybeSocks(latestUrl(), headers, remainingMs(), (64 * 1024))
                if ((((r)!!.status >= 300) && ((r)!!.status < 400))) {
                    tag = tagFromLocation((r)!!.header("location"))
                } else if (((r)!!.status == 404)) {
                    throw Exception("no release published yet")
                } else {
                    throw Exception(("GitHub HTTP " + (r)!!.status))
                }
            }
            if ((tag)!!.isEmpty()) {
                throw Exception("no release published yet")
            }
            var rel: Updater.Release? = Updater.Release()
            (rel)!!.tag = tag
            (rel)!!.name = tag
            (rel)!!.prerelease = isPrereleaseTag(tag)
            // fix5 F5: assets are best-effort. The tag is
            // already known; an expanded_assets failure
            // (HTTP error, timeout, thrown fetch) must not
            // discard it — notify-only needs only the tag,
            // and the dialog handles a missing asset. Empty
            // assets on failure, never a thrown check.
            try {
                var assets: Health.SocksHttpResponse? = fetchMaybeSocks(expandedAssetsUrl(tag), headers, remainingMs(), ((2 * 1024) * 1024))
                if (((assets)!!.status == 200)) {
                    ((rel)!!.assets)!!.addAll((parseExpandedAssets(String(((assets)!!.body)!!, charset("UTF-8")), tag))!!)
                }
            } catch (ignored: Exception) {
                // known tag stands with empty assets
            }
            return rel
        }
        /** Only https on GitHub hosts; redirects followed manually to
             *  the same allowlist (release assets redirect to
             *  *.githubusercontent.com). Connected state streams through
             *  the session SOCKS in domain form; idle is direct. */
        internal @JvmStatic fun githubRedirect(url: String?, status: Int, location: String?): String? {
            var u: URL? = URL(url)
            var host: String? = (if (((u)!!.getHost() == null)) "" else ((u)!!.getHost())!!.lowercase(Locale.ROOT))
            // Userinfo / non-443 port on an allowlisted host
            // are refused (qa v3.04).
            var ok: Boolean = ("https".equals((u)!!.getProtocol()) && ((((host)!!.equals("github.com") || (host)!!.equals("api.github.com")) || (host)!!.endsWith(".githubusercontent.com")))) && (u)!!.getUserInfo() == null && ((u)!!.getPort() < 0 || (u)!!.getPort() == 443)
            if (!(ok)) {
                throw Exception(("download host not allowed: " + host))
            }
            if (((status >= 300) && (status < 400))) {
                if (((location == null) || (location)!!.isEmpty())) {
                    throw Exception("redirect without location")
                }
                return URL(u, location).toString()
            }
            return null
        }
        /** Download with progress + cancel; partial file deleted on cancel. */
        @JvmStatic fun download(a: Updater.Asset?, dest: File?, progress: Updater.Progress?): File? {
            return download(a, dest, progress, ((300L * 1024) * 1024))
        }
        @JvmStatic fun download(a: Updater.Asset?, dest: File?, progress: Updater.Progress?, maxBytes: Long): File? {
            if (fetchBlockedConnecting) {
                throw Exception("fetch deferred while connecting")
            }
            var cur: String? = (a)!!.url
            // One wall-clock deadline for the whole download,
            // across every redirect hop (v3.04 audit).
            val downloadDeadlineMs: Long = System.currentTimeMillis() + downloadWallTimeoutMs(maxBytes)
            var hop____loop20: Int = 0
            __loop20@ while ((hop____loop20 <= 5)) {
                // Gate rechecked per redirect hop (audit v2.52):
                // connecting between hops left the next hop direct.
                if (fetchBlockedConnecting) {
                    throw Exception("fetch deferred while connecting")
                }
                githubRedirect(cur, 200, null)
                // host allowlist check
                val done: LongArray? = longArrayOf((0).toLong())
                val total: LongArray? = longArrayOf((-(1)).toLong())
                val tooLarge: BooleanArray? = booleanArrayOf(false)
                val cancelled: BooleanArray? = booleanArrayOf(false)
                val timedOut: BooleanArray? = booleanArrayOf(false)
                val gateChanged: BooleanArray? = booleanArrayOf(false)
                val epochAtStart: Long = fetchEpoch
                val deadlineMs: Long = downloadDeadlineMs
                if (System.currentTimeMillis() > deadlineMs) {
                    throw Exception("download timed out")
                }
                if ((progress != null) && (progress)!!.isCancelled()) {
                    throw Exception("cancelled")
                }
                var tmp: File? = File((java.lang.String.valueOf((dest)!!.getAbsolutePath()) + ".part"))
                var head: Health.SocksHttpResponse? = null
                try {
                    var port: Int = sessionSocksPort
                    val `out`: FileOutputStream? = FileOutputStream(tmp)
                    var __ex21: Throwable? = null
                    try {
                        var sink: Health.SocksBodySink? = object : Health.SocksBodySink { override fun write(buf: ByteArray?, off: Int, len: Int): Boolean { return run __lam22@{
                            if (((progress != null) && (progress)!!.isCancelled())) {
                                (cancelled)!![0] = true
                                return@__lam22 false
                            }
                            // Wall-clock deadline + gate epoch in
                            // the sink: bounds slow-drip SOCKS and
                            // direct downloads alike (audit v3.02).
                            if (System.currentTimeMillis() > deadlineMs) {
                                (timedOut)!![0] = true
                                return@__lam22 false
                            }
                            if (fetchEpoch != epochAtStart) {
                                (gateChanged)!![0] = true
                                return@__lam22 false
                            }
                            (done)!![0] = ((done)!![0] + len)
                            if (((done)!![0] > maxBytes)) {
                                (tooLarge)!![0] = true
                                return@__lam22 false
                            }
                            (`out`)!!.write((buf)!!, off, len)
                            if ((progress != null)) {
                                (progress)!!.onProgress((done)!![0], (total)!![0])
                            }
                            return@__lam22 true
                        } } }
                        var headers: MutableMap<String?, String?>? = java.util.LinkedHashMap<String?, String?>()
                        (headers)!!.put("User-Agent", "IcyNG-Updater")
                        if ((port > 0)) {
                            head = Health.streamViaSocks(port, sessionSocksUser, sessionSocksPass, cur, headers, Math.max(1L, deadlineMs - System.currentTimeMillis()).toInt(), null, sink)
                        } else {
                            // Wall cap enforced in sink (v3.02).
                            var c: HttpURLConnection? = ((URL(cur).openConnection()) as HttpURLConnection?)
                            var cancelDl: Runnable? = Health.registerDirectFetch(object : Runnable { override fun run() { run __lam23@{
                                (gateChanged)!![0] = true
                                try {
                                    (c)!!.disconnect()
                                } catch (ignored: Throwable) {
                                }
                            } } })
                            if (fetchBlockedConnecting || sessionSocksPort > 0 || fetchEpoch != epochAtStart || (gateChanged)!![0]) {
                                Health.unregisterDirectFetch(cancelDl)
                                (c)!!.disconnect()
                                throw Exception("fetch deferred while connecting")
                            }
                            (c)!!.setInstanceFollowRedirects(false)
                            (c)!!.setConnectTimeout(15000)
                            (c)!!.setReadTimeout(30000)
                            (c)!!.setRequestProperty("User-Agent", "IcyNG-Updater")
                            try {
                                if ((gateChanged)!![0] || fetchEpoch != epochAtStart) {
                                    throw Exception("fetch deferred while connecting")
                                }
                                var code: Int = (c)!!.getResponseCode()
                                (total)!![0] = (c)!!.getContentLengthLong()
                                var rh: MutableMap<String?, String?>? = java.util.LinkedHashMap<String?, String?>()
                                var loc: String? = (c)!!.getHeaderField("Location")
                                if ((loc != null)) {
                                    (rh)!!.put("location", loc)
                                }
                                if (((code >= 200) && (code < 300))) {
                                    val `in`: InputStream? = (c)!!.getInputStream()
                                    var __ex24: Throwable? = null
                                    try {
                                        var chunk: ByteArray? = ByteArray(65536)
                                        var n: Int = 0
                                        __loop25@ while (((run { n = (`in`)!!.read(chunk); n }) >= 0)) {
                                            if (!((sink)!!.write((chunk)!!, 0, n))) {
                                                break@__loop25
                                            }
                                        }
                                    } catch (__t: Throwable) { __ex24 = __t; throw __t } finally {
                                        try { `in`?.close() } catch (__ce: Throwable) { if (__ex24 == null) throw __ce else __ex24!!.addSuppressed(__ce) }
                                    }
                                }
                                head = Health.SocksHttpResponse(code, rh, ByteArray(0))
                            } finally {
                                Health.unregisterDirectFetch(cancelDl)
                                (c)!!.disconnect()
                            }
                        }
                    } catch (__t: Throwable) { __ex21 = __t; throw __t } finally {
                        try { `out`?.close() } catch (__ce: Throwable) { if (__ex21 == null) throw __ce else __ex21!!.addSuppressed(__ce) }
                    }
                } catch (e: Health.SinkStopped) {
                    (tmp)!!.delete()
                    throw Exception((if ((cancelled)!![0]) "cancelled" else (if ((timedOut)!![0]) "download timed out" else (if ((gateChanged)!![0]) "fetch deferred while connecting" else (if ((tooLarge)!![0]) "download too large" else "download stopped")))))
                } catch (e: Exception) {
                    (tmp)!!.delete()
                    // no .part leak (audit v2.62)
                    throw (e)!!
                }
                var next: String? = githubRedirect(cur, (head)!!.status, (head)!!.header("location"))
                if ((next != null)) {
                    (tmp)!!.delete()
                    cur = next
                    hop____loop20++
                    continue@__loop20
                }
                if ((cancelled)!![0] || ((progress != null) && (progress)!!.isCancelled())) {
                    (tmp)!!.delete()
                    throw Exception("cancelled")
                }
                if ((timedOut)!![0]) {
                    (tmp)!!.delete()
                    throw Exception("download timed out")
                }
                if ((gateChanged)!![0] || fetchEpoch != epochAtStart) {
                    // A redirect hop may legitimately follow a
                    // gate change only by re-deciding SOCKS vs
                    // direct; never finish a direct hop across it.
                    (tmp)!!.delete()
                    throw Exception("fetch deferred while connecting")
                }
                if ((tooLarge)!![0]) {
                    (tmp)!!.delete()
                    throw Exception("download too large")
                }
                if (((head)!!.status != 200)) {
                    (tmp)!!.delete()
                    throw Exception(("HTTP " + (head)!!.status))
                }
                if (!downloadComplete((done)!![0], (total)!![0])) {
                    (tmp)!!.delete()
                    throw Exception("download incomplete: " +
                        (done)!![0] + "/" + (total)!![0])
                }
                // No delete-before-rename (audit v2.70): that window
                // lost the previous verified file when rename failed.
                // renameTo replaces atomically on Android/Linux.
                if (!((tmp)!!.renameTo(dest))) {
                    (tmp)!!.delete()
                    throw Exception("download rename failed")
                }
                return dest
                hop____loop20++
            }
            throw Exception("too many redirects")
        }
    }
}
