package com.ali.icyng

import java.util.ArrayList
import java.util.HashMap
import java.util.HashSet
import java.util.LinkedHashMap

/**
 * Free-config discovery (Ali's request): a periodically refreshed,
 * read-only cache of public free configs from patterniha/Free-Configs.
 *
 * Safety contract:
 *  - the cache is SEPARATE from the user's own config list; fetching
 *    never adds anything to the main list;
 *  - a config enters the main list only when the user explicitly
 *    picks it (selected / add-all), deduplicated by canonical id;
 *  - free servers are untrusted: whoever runs one can see the
 *    traffic that goes through it. The UI says so plainly.
 * Pure Java (JVM-testable); network + alarms live in
 * {@link FreeConfigFetcher}.
 */
class FreeConfigs {
    private constructor() {
    }
    /** One verified free-config source. Only sources checked for
         *  activity, update cadence and license are listed here
         *  (checked 2026-12-27; see docs/FREE-SOURCES.md). */
    class Source {
        @JvmField var id: String? = null
        @JvmField var name: String? = null
        @JvmField var page: String? = null
        @JvmField var url: String? = null
        @JvmField var license: String? = null
        @JvmField var updateNote: String? = null
        @JvmField var defaultEnabled: Boolean = false
        internal constructor(id: String?, name: String?, page: String?, url: String?, license: String?, updateNote: String?, def: Boolean) {
            this.id = id
            this.name = name
            this.page = page
            this.url = url
            this.license = license
            this.updateNote = updateNote
            this.defaultEnabled = def
        }
        open fun label(): String? {
            return ("free:" + id)
        }
    }
    /** Enabled source ids from the stored csv; default = Patterniha. */
    // fully off
    // Unknown ids = no source, never silently the default
    // (audit v2.30): an explicit choice must not fetch from a
    // source the user did not pick.
    /** Display name for a provenance label ("free:<id>"). */
    // unknown source: never mislabel
    /** Default source (back-compat constants). */
    /** Periodic refresh cadence: once a day, matching upstream. */
    /** One real ping measurement for one profile; -1 = no answer. */
    fun interface PingFn {
        fun ping(p: Profile?): Long
    }
    /** Receives each finished result in test order (live sort). */
    fun interface PingResult {
        fun onResult(p: Profile?, ms: Long)
    }
    /**
         * Sequential free-config ping (owner: one by one, never all at
         * once). Exactly one measurement runs at a time; cancellation is
         * checked before each profile and again after it, so a result
         * that lands after cancel is discarded and no next profile is
         * started. Untested profiles are never reported as -1.
         * Returns how many results were delivered.
         */
    /** Hard cap so a hostile/huge list cannot flood the cache. */
    /** Due when never fetched or the last fetch is >= 24h old. */
    /**
         * Parse a fetched body into the free cache list: comment/header
         * lines (starting with '#') and anything unparseable are skipped
         * by the shared import parser, duplicates collapse by canonical
         * id, and the list is capped. Cached entries are marked
         * non-manual with no owning subscription, so they can never be
         * mistaken for the user's own configs.
         */
    /** Dedupe + cap + provenance marking for a parsed free list. */
    /**
         * Replace the cache with a fresh list while keeping the ping
         * results already measured for configs that survived, so a
         * refresh does not wipe the user's test results.
         */
    // refresh clears ping
    // Fresh entries already carry their source label; dedupe
    // across sources by canonical id, first source wins and the
    // other sources are recorded in params for display.
    // Round-robin across sources so the first source cannot
    // fill the whole cap and starve later sources (audit).
    // Refresh clears every ping (owner): no ping is shown
    // after a refresh until the user runs a fresh real
    // one-by-one test, which live-sorts as results land.
    // Kept entries from a failed source are cleared too.
    class AddResult {
        @JvmField var added: Int = 0
        @JvmField var duplicates: Int = 0
        @JvmField var capped: Int = 0
    }
    companion object {
        @JvmField val SOURCES: Array<FreeConfigs.Source?>? = arrayOf(FreeConfigs.Source("patterniha", "Patterniha Free-Configs", "https://github.com/patterniha/Free-Configs", ("https://raw.githubusercontent.com/patterniha/Free-Configs" + "/main/configs.txt#Patterniha-F"), "MIT", "24h", true), FreeConfigs.Source("barryfar", "barry-far V2ray-config", "https://github.com/barry-far/V2ray-config", ("https://raw.githubusercontent.com/barry-far/V2ray-config" + "/main/Sub1.txt"), "MIT", "15min", false), FreeConfigs.Source("psg", "itsyebekhe PSG", "https://github.com/itsyebekhe/PSG", ("https://raw.githubusercontent.com/itsyebekhe/PSG" + "/main/subscriptions/xray/mix"), "MIT", "6h", false))
        @JvmStatic fun sourceById(id: String?): FreeConfigs.Source? {
            __loop1@ for (src in (SOURCES)!!) {
                if (((src)!!.id)!!.equals(id)) {
                    return src
                }
            }
            return (SOURCES)!![0]
        }
        @JvmStatic fun enabledSources(csv: String?): MutableList<FreeConfigs.Source?>? {
            var `out`: MutableList<FreeConfigs.Source?>? = ArrayList<FreeConfigs.Source?>()
            if (((csv != null) && ((csv)!!.trim { it <= ' ' })!!.equals("off"))) {
                return `out`
            }
            if (((csv == null) || ((csv)!!.trim { it <= ' ' })!!.isEmpty())) {
                __loop2@ for (src in (SOURCES)!!) {
                    if ((src)!!.defaultEnabled) {
                        (`out`)!!.add(src)
                    }
                }
                return `out`
            }
            var ids: MutableSet<String?>? = HashSet<String?>()
            __loop3@ for (part in (java.util.regex.Pattern.compile(",").split((csv)!!))!!) {
                (ids)!!.add((part)!!.trim { it <= ' ' })
            }
            __loop4@ for (src in (SOURCES)!!) {
                if ((ids)!!.contains(((src)!!.id)!!)) {
                    (`out`)!!.add(src)
                }
            }
            return `out`
        }
        @JvmStatic fun enabledCsv(enabled: MutableList<FreeConfigs.Source?>?): String? {
            if (((enabled == null) || (enabled)!!.isEmpty())) {
                return "off"
            }
            var sb: StringBuilder? = StringBuilder()
            __loop5@ for (src in (enabled)!!) {
                if (((sb)!!.length > 0)) {
                    (sb)!!.append(',')
                }
                (sb)!!.append((src)!!.id)
            }
            return (sb)!!.toString()
        }
        @JvmStatic fun sourceNameForLabel(label: String?): String? {
            if (((label != null) && (label)!!.startsWith("free:"))) {
                var id: String = ((label)!!.substring(5))!!.trim { it <= ' ' }
                __loop6@ for (src in (SOURCES)!!) {
                    if (((src)!!.id)!!.equals(id)) {
                        return (src)!!.name
                    }
                }
                return label
            }
            return (if ((label == null)) "" else label)
        }
        @JvmField val SOURCE_PAGE: String? = ((SOURCES)!![0])!!.page
        @JvmField val SOURCE_URL: String? = ((SOURCES)!![0])!!.url
        @JvmField val SOURCE_LABEL: String? = ((SOURCES)!![0])!!.label()
        const val REFRESH_INTERVAL_MS: Long = (24L * 3600000L)
        /** Fastest enabled source cadence drives refresh
         *  (batch4-37): display 15min/6h is real. */
        @JvmStatic fun cadenceMs(note: String?): Long {
            var n: String = (note ?: "").trim().lowercase()
            return when {
                n.endsWith("min") -> (n.dropLast(3).toLongOrNull() ?: 24L) * 60000L
                n.endsWith("h") -> (n.dropLast(1).toLongOrNull() ?: 24L) * 3600000L
                else -> REFRESH_INTERVAL_MS
            }
        }
        @JvmStatic fun refreshIntervalMs(enabledIds: Set<String?>?): Long {
            var best: Long = REFRESH_INTERVAL_MS
            for (s in SOURCES ?: emptyArray()) {
                if (s != null && ((enabledIds == null && s.defaultEnabled)
                        || (enabledIds != null && enabledIds.contains(s.id)))) {
                    best = Math.min(best, cadenceMs(s.updateNote))
                }
            }
            return Math.max(15L * 60000L, best)
        }
        @JvmStatic fun testSequentially(profiles: MutableList<Profile?>?, fn: FreeConfigs.PingFn?, cancelled: java.util.function.BooleanSupplier?, result: FreeConfigs.PingResult?): Int {
            if (((profiles == null) || (fn == null))) {
                return 0
            }
            var delivered: Int = 0
            __loop7@ for (p in (profiles)!!) {
                if ((p == null)) {
                    continue@__loop7
                }
                if (((cancelled != null) && (cancelled)!!.getAsBoolean())) {
                    break@__loop7
                }
                var ms: Long = 0L
                try {
                    ms = (fn)!!.ping(p)
                } catch (e: Throwable) {
                    ms = (-(1)).toLong()
                }
                if (((cancelled != null) && (cancelled)!!.getAsBoolean())) {
                    break@__loop7
                }
                if ((result != null)) {
                    (result)!!.onResult(p, (if ((ms >= (0).toLong())) ms else -(1L)))
                }
                delivered++
            }
            return delivered
        }
        const val MAX_FREE_PROFILES: Int = 500
        @JvmStatic fun isDue(lastUpdatedAt: Long, nowMs: Long): Boolean =
            isDue(lastUpdatedAt, nowMs, null)
        /** Cadence-aware due (reaudit 53): the fastest
         *  ENABLED source drives scheduling, not only the
         *  default source's 24h. */
        @JvmStatic fun isDue(lastUpdatedAt: Long, nowMs: Long,
                enabledIds: Set<String?>?): Boolean {
            if ((lastUpdatedAt <= (0).toLong())) {
                return true
            }
            return ((nowMs - Math.min(lastUpdatedAt, nowMs))
                >= refreshIntervalMs(enabledIds))
        }
        @JvmStatic fun nextDueAt(lastUpdatedAt: Long, nowMs: Long): Long =
            nextDueAt(lastUpdatedAt, nowMs, null)
        @JvmStatic fun nextDueAt(lastUpdatedAt: Long, nowMs: Long,
                enabledIds: Set<String?>?): Long {
            if ((lastUpdatedAt <= (0).toLong())) {
                return nowMs
            }
            return (Math.min(lastUpdatedAt, nowMs)
                + refreshIntervalMs(enabledIds))
        }
        /** Per-source shrink guard (reaudit 27): a source
         *  returning less than half its cached count (and
         *  losing at least 2) is treated as a failed source;
         *  its cache is kept instead of cementing a
         *  truncated/partial body. */
        @JvmStatic fun sourceShrinkBlocked(oldCount: Int,
                freshCount: Int): Boolean {
            if (oldCount <= 0 || freshCount >= oldCount) {
                return false
            }
            val dropped = oldCount - freshCount
            return dropped >= 2 && dropped * 2 >= oldCount
        }
        @JvmStatic fun parseBody(body: String?): MutableList<Profile?>? {
            return parseBody(body, (SOURCES)!![0])
        }
        @JvmStatic fun parseBody(body: String?, source: FreeConfigs.Source?): MutableList<Profile?>? {
            var found: MutableList<Profile?>? = Profile.parseImport(Profile.decodeSubscription((if ((body == null)) "" else body)))
            return normalize(found, source)
        }
        @JvmStatic fun normalize(found: MutableList<Profile?>?): MutableList<Profile?>? {
            return normalize(found, (SOURCES)!![0])
        }
        @JvmStatic fun normalize(found: MutableList<Profile?>?, source: FreeConfigs.Source?): MutableList<Profile?>? {
            var byId: MutableMap<String?, Profile?>? = LinkedHashMap<String?, Profile?>()
            if ((found != null)) {
                __loop8@ for (p in (found)!!) {
                    if ((((p == null) || ((p)!!.id == null)) || ((p)!!.id)!!.isEmpty())) {
                        continue@__loop8
                    }
                    (p)!!.manual = false
                    (p)!!.subscriptionId = ""
                    (p)!!.subscription = (source)!!.label()
                    (byId)!!.putIfAbsent((p)!!.id, p)
                    if (((byId)!!.size >= MAX_FREE_PROFILES)) {
                        break@__loop8
                    }
                }
            }
            return ArrayList<Profile?>((byId)!!.values)
        }
        /** Free-cache ping epoch, SEPARATE from the global
             *  Health.PING_EPOCH (audit v3.02): a free refresh must
             *  invalidate in-flight FREE ping results only, never
             *  discard a main-list ping test running at the same
             *  time (and vice versa). */
        @JvmField val FREE_PING_EPOCH: java.util.concurrent.atomic.AtomicLong? =
            java.util.concurrent.atomic.AtomicLong()
        @JvmStatic fun freePingStale(epochAtStart: Long): Boolean {
            return epochAtStart != (FREE_PING_EPOCH)!!.`get`()
        }
        /** Timestamp to store after a refresh (audit v3.02):
             *  a PARTIAL failure (some enabled sources failed and
             *  their stale entries were kept) must not stamp a
             *  fresh time, or the failed sources are not retried
             *  for a whole interval and stale entries look new.
             *  Partial = keep the previous stamp (due again on
             *  next open/alarm); full success = now. Callers in
             *  FreeConfigFetcher must use this instead of
             *  System.currentTimeMillis() unconditionally. */
        @JvmStatic fun updatedAtAfterRefresh(previousMs: Long, nowMs: Long, okSources: Int, totalSources: Int): Long {
            if (totalSources <= 0 || okSources >= totalSources) return nowMs
            return if (previousMs > 0L) previousMs else 0L
        }
        @JvmStatic fun mergeCache(oldCache: MutableList<Profile?>?, fresh: MutableList<Profile?>?): MutableList<Profile?>? {
            (FREE_PING_EPOCH)!!.incrementAndGet()
            var oldById: MutableMap<String?, Profile?>? = HashMap<String?, Profile?>()
            if ((oldCache != null)) {
                __loop9@ for (p in (oldCache)!!) {
                    if (p != null && (p)!!.subscription != null) (oldById)!!.put((p)!!.id, p)
                }
            }
            var `out`: MutableList<Profile?>? = ArrayList<Profile?>()
            var seen: MutableMap<String?, Profile?>? = LinkedHashMap<String?, Profile?>()
            if ((fresh != null)) {
                var bySrc: MutableMap<String?, java.util.Deque<Profile?>?>? = LinkedHashMap<String?, java.util.Deque<Profile?>?>()
                __loop10@ for (p in (fresh)!!) {
                    if ((p == null)) {
                        continue@__loop10
                    }
                    ((bySrc)!!.computeIfAbsent((if (((p)!!.subscription == null)) "" else (p)!!.subscription), { k -> java.util.ArrayDeque() }))!!.add(p)
                }
                var interleaved: MutableList<Profile?>? = ArrayList<Profile?>()
                var more: Boolean = true
                __loop11@ while (more) {
                    more = false
                    __loop12@ for (q in ((bySrc)!!.values)!!) {
                        var p: Profile? = (q)!!.poll()
                        if ((p != null)) {
                            (interleaved)!!.add(p)
                            more = true
                        }
                    }
                }
                __loop13@ for (p in (interleaved)!!) {
                    if ((((p == null) || ((p)!!.id == null)) || ((p)!!.id)!!.isEmpty())) {
                        continue@__loop13
                    }
                    var first: Profile? = (seen)!!.`get`((p)!!.id)
                    if ((first == null)) {
                        (seen)!!.put((p)!!.id, p)
                        (`out`)!!.add(p)
                        if (((`out`)!!.size >= MAX_FREE_PROFILES)) {
                            break@__loop13
                        }
                    } else if (!(((first)!!.subscription)!!.equals((p)!!.subscription))) {
                        var extra: String? = (first)!!.`param`("freeAlsoIn")
                        var name: String? = sourceNameForLabel((p)!!.subscription)
                        if (!((extra)!!.contains((name)!!))) {
                            ((first)!!.params)!!.put("freeAlsoIn", (if ((extra)!!.isEmpty()) name else ((extra + ", ") + name)))
                        }
                    }
                }
            }
            __loop14@ for (p in (`out`)!!) {
                (p)!!.pingMs = (-(2)).toLong()
                (p)!!.tcpPingMs = (-(2)).toLong()
                (p)!!.lastPingKind = ""
            }
            return `out`
        }
        /**
             * Add user-chosen free configs to the main list. Only ever called
             * from an explicit user action. Dedupe by canonical id against
             * the main list and within the chosen set; added copies become
             * manual (they survive subscription refreshes and cache
             * refreshes) and keep their measured ping + provenance label.
             * The cache entries themselves are not mutated.
             */
        @JvmStatic fun addChosen(mainList: MutableList<Profile?>?, chosen: MutableList<Profile?>?): FreeConfigs.AddResult? {
            var r: FreeConfigs.AddResult? = FreeConfigs.AddResult()
            var ids: MutableSet<String?>? = HashSet<String?>()
            __loop15@ for (p in (mainList)!!) {
                (ids)!!.add((p)!!.id)
            }
            if ((chosen == null)) {
                return r
            }
            __loop16@ for (p in (chosen)!!) {
                if ((p == null)) {
                    continue@__loop16
                }
                if (((mainList)!!.size >= StoreData.MAX_PROFILES)) {
                    (r)!!.capped++
                    continue@__loop16
                }
                if (!((ids)!!.add((p)!!.id))) {
                    (r)!!.duplicates++
                    continue@__loop16
                }
                var copy: Profile? = copyOf(p)
                (copy)!!.manual = true
                (copy)!!.subscriptionId = ""
                (copy)!!.subscription = (if ((((p)!!.subscription == null) || ((p)!!.subscription)!!.isEmpty())) SOURCE_LABEL else (p)!!.subscription)
                (mainList)!!.add(copy)
                (r)!!.added++
            }
            return r
        }
        /** Deep-enough copy: params map is copied, scalars are values. */
        @JvmStatic fun copyOf(p: Profile?): Profile? {
            var c: Profile? = Profile()
            (c)!!.id = (p)!!.id
            (c)!!.name = (p)!!.name
            (c)!!.protocol = (p)!!.protocol
            (c)!!.address = (p)!!.address
            (c)!!.port = (p)!!.port
            (c)!!.credential = (p)!!.credential
            (c)!!.rawLink = (p)!!.rawLink
            (c)!!.subscription = (p)!!.subscription
            (c)!!.subscriptionId = (p)!!.subscriptionId
            (c)!!.manual = (p)!!.manual
            (c)!!.pingMs = (p)!!.pingMs
            (c)!!.tcpPingMs = (p)!!.tcpPingMs
            (c)!!.lastPingKind = (p)!!.lastPingKind
            ((c)!!.params)!!.putAll(((p)!!.params)!!)
            return c
        }
        /** Ids of free configs already present in the main list. */
        @JvmStatic fun alreadyAddedIds(mainList: MutableList<Profile?>?): MutableSet<String?>? {
            var ids: MutableSet<String?>? = HashSet<String?>()
            if ((mainList != null)) {
                __loop17@ for (p in (mainList)!!) {
                    (ids)!!.add((p)!!.id)
                }
            }
            return ids
        }
    }
}
