package com.ali.icyng

import java.util.ArrayList
import java.util.Comparator
import java.util.HashMap
import java.util.IdentityHashMap
import java.util.LinkedHashMap
import java.util.Locale

/**
 * Profile-list organization (original, pure Java, no I/O): multi-field
 * search, sorting by ping/name/protocol, duplicate/invalid cleanup
 * planning, and import merge for backup restore.
 *
 * Invariants: search/sort/merge return new lists sharing the same
 * Profile instances and never mutate their inputs (applyCleanup is the
 * documented exception); null lists are treated as empty and null
 * entries are skipped.
 */
class Organize {
    private constructor() {
    }
    // ---------------------------------------------------------------- search
    /**
         * Multi-field search. The query is split on whitespace and EVERY term
         * must match (case-insensitive substring) at least one of: name,
         * protocol, address, address:port, badge, subscription label/URL and
         * subscriptionId. An empty/null query returns a copy of the whole
         * list, in original order.
         */
    // ------------------------------------------------------------------ sort
    /**
         * Sort a copy of the list; the input order is left untouched.
         *  - "ping": lowest measured ping first, unmeasured (pingMs &lt; 0)
         *    last, ties by name;
         *  - "name": name A-Z case-insensitive (empty names last), ties by
         *    protocol then address;
         *  - "protocol": protocol A-Z, ties by name.
         * Unknown/null modes keep the original order. Sorting is stable.
         */
    // Real-delay and TCPing are different measurements
    // and must never be interleaved as if comparable:
    // real results first (lowest first), then TCP-only
    // results (lowest first), then unmeasured/failed.
    // original order
    /** 0 = real delay measured, 1 = TCPing only, 2 = none/failed. */
    /** Best measured ping for sorting; Long.MAX_VALUE when none. */
    // --------------------------------------------------------------- grouping
    /**
         * Group an already-sorted list for display, preserving sort order
         * inside each group:
         *  - "protocol": one group per protocol badge;
         *  - "favorites": "__fav" group first, then subscription groups,
         *    then "" (manual/default); favorites appear only in "__fav";
         *  - anything else ("subscription"): one group per subscription
         *    id in subIds order, then "" for manual/unknown.
         * Empty groups are kept (UI skips them) so counts stay honest.
         */
    // --------------------------------------------------------------- cleanup
    /** One planned removal: the exact instance plus why it was planned. */
    class CleanupEntry {
        @JvmField var profile: Profile? = null
        /** "duplicate", "invalid" or "duplicate+invalid". */
        @JvmField var reason: String? = null
        /** Issue codes; empty for a pure duplicate. */
        @JvmField var issues: MutableList<String?>? = null
        internal constructor(profile: Profile?, reason: String?, issues: MutableList<String?>?) {
            this.profile = profile
            this.reason = reason
            this.issues = issues
        }
    }
    /**
         * Preview of a cleanup, built by {@link #planCleanup}. Nothing is
         * removed until {@link #applyCleanup} runs, so the UI can show the
         * plan and let the user confirm.
         */
    class CleanupPlan {
        @JvmField val entries: MutableList<Organize.CleanupEntry?>? = ArrayList<Organize.CleanupEntry?>()
        /** Every planned instance, in list order (same set as entries). */
        @JvmField val toRemove: MutableList<Profile?>? = ArrayList<Profile?>()
        /** Planned instances that are extra copies of a kept profile. */
        @JvmField val duplicates: MutableList<Profile?>? = ArrayList<Profile?>()
        /** Planned instances that are invalid / cannot connect. */
        @JvmField val invalid: MutableList<Profile?>? = ArrayList<Profile?>()
        open fun isEmpty(): Boolean {
            return (entries)!!.isEmpty()
        }
        open fun size(): Int {
            return (entries)!!.size
        }
    }
    /** Issue codes that make a profile invalid for cleanup purposes. */
    // Custom MITM/Serverless profiles legitimately have no
    // address/port (the subscription inside carries servers);
    // planning them invalid would wipe them on cleanup.
    // Only structurally broken profiles are cleanup-invalid.
    // Consent/fixable states (insecure consent, hy2 pin) must
    // never be deleted by cleanup.
    /**
         * Plan a cleanup (pure preview, input untouched):
         *  - duplicates: profiles sharing a non-empty canonical id collapse
         *    to one keeper — valid first, then manual, then best (lowest
         *    measured) ping, then earliest in the list;
         *  - invalid: missing id/address, bad port, or unconnectable.
         * A profile that is both a duplicate and invalid appears once, with
         * reason "duplicate+invalid". If every copy of a duplicated id is
         * invalid, all of them are planned (no invalid keeper is preserved).
         */
    /** Keeper preference: valid beats invalid, then manual, then best ping. */
    /**
         * Apply a plan: removes the planned instances (by identity) from
         * {@code list} in place and returns how many were actually removed.
         */
    // ------------------------------------------------- race-safe list edits
    // The UI list can be stale by save time (background refresh,
    // delete, cleanup or addFree landed while a sheet was open).
    // These helpers run on the FRESH stored list inside
    // Store.updateData, keyed by id, so a save never resurrects a
    // deleted profile or drops one added meanwhile.
    /** Insert or replace by id: the entry with replaceId (the
         *  pre-edit id) is replaced in place; else an entry with the
         *  saved id is replaced; else the profile is appended.
         *  Returns true when an existing entry was replaced. */
    // No duplicate id (v2.78): drop another entry
    // already carrying saved.id.
    // Cap = StoreData.MAX_PROFILES (audit v2.74): adding
    // past it saved fine then vanished on restart.
    /** Remove every entry whose id is in ids; returns the count. */
    /**
         * Apply a confirmed cleanup plan to the fresh list: re-plan on
         * fresh data (instances changed since the preview) but remove
         * only entries whose id AND reason were in the confirmed plan,
         * so a profile added after the preview is never deleted by a
         * stale confirmation and the duplicate keeper survives.
         */
    // Count-capped (audit v2.73): confirming ONE duplicate
    // of an id must not delete a second duplicate added
    // after the preview; missing-id entries (empty id) are
    // keyed by reason alone so they can be removed at all.
    // ----------------------------------------------------------------- merge
    /** Result of {@link #mergeImport}: merged list plus import accounting. */
    class MergeResult {
        @JvmField val profiles: MutableList<Profile?>? = ArrayList<Profile?>()
        /** Incoming profiles whose id was new. */
        @JvmField var added: Int = 0
        /** Incoming profiles dropped because their id already existed. */
        @JvmField var duplicates: Int = 0
        /** Existing profiles whose name was refreshed from the import. */
        @JvmField var updated: Int = 0
        /** Incoming new profiles refused by the profile cap. */
        @JvmField var capped: Int = 0
    }
    companion object {
        /** Persian/Arabic search normalization (batch4-4):
         *  ي/ك variants, ZWNJ, diacritics and tatweel fold. */
        @JvmStatic fun normalizeSearch(s: String?): String {
            if (s == null) return ""
            var out = StringBuilder()
            for (c in s.lowercase(Locale.ROOT)) {
                when (c) {
                    'ي', 'ى' -> out.append('ی')
                    'ك' -> out.append('ک')
                    'ة' -> out.append('ه')
                    '\u200c', '\u200d', '\u0640' -> {}
                    in '\u064b'..'\u0652', '\u0670' -> {}
                    else -> out.append(c)
                }
            }
            return out.toString()
        }
        @JvmStatic fun searchProfiles(list: MutableList<Profile?>?, query: String?,
                                      subTitles: Map<String?, String?>?): MutableList<Profile?>? {
            var base = searchProfiles(list, query)
            if (subTitles.isNullOrEmpty() || query.isNullOrBlank()) return base
            var terms = normalizeSearch(query).split(Regex("\\s+"))
                .filter { it.isNotEmpty() }
            var seen = base!!.map { it!!.id }.toHashSet()
            for (p in list ?: emptyList()) {
                if (p == null || seen.contains(p.id)) continue
                var title = normalizeSearch(subTitles[p.subscriptionId])
                if (terms.all { title.contains(it) }) base.add(p)
            }
            return base
        }
        @JvmStatic fun searchProfiles(list: MutableList<Profile?>?, query: String?): MutableList<Profile?>? {
            var `out`: MutableList<Profile?>? = ArrayList<Profile?>()
            if ((list == null)) {
                return `out`
            }
            var terms: MutableList<String?>? = ArrayList<String?>()
            if ((query != null)) {
                __loop1@ for (t in (java.util.regex.Pattern.compile("\\s+").split(normalizeSearch(query)))!!) {
                    if (!((t)!!.isEmpty())) {
                        (terms)!!.add(t)
                    }
                }
            }
            __loop2@ for (p in (list)!!) {
                if ((p == null)) {
                    continue@__loop2
                }
                if (((terms)!!.isEmpty() || matchesAll(p, terms))) {
                    (`out`)!!.add(p)
                }
            }
            return `out`
        }
        private @JvmStatic fun matchesAll(p: Profile?, terms: MutableList<String?>?): Boolean {
            var fields: Array<String?>? = arrayOf(lower((p)!!.name), lower((p)!!.protocol), lower((p)!!.address), ((lower((p)!!.address) + ":") + (p)!!.port), lower((p)!!.badge()), lower((p)!!.subscription), lower((p)!!.subscriptionId))
            __loop3@ for (term in (terms)!!) {
                var hit: Boolean = false
                __loop4@ for (f in (fields)!!) {
                    if ((f)!!.contains((term)!!)) {
                        hit = true
                        break@__loop4
                    }
                }
                if (!(hit)) {
                    return false
                }
            }
            return true
        }
        const val SORT_PING: String = "ping"
        const val SORT_NAME: String = "name"
        const val SORT_PROTOCOL: String = "protocol"
        const val SORT_MANUAL: String = "manual"
        /** Drag reorder: move one profile to [toIndex] in
         *  stored order, shifting the profiles between.
         *  Returns true only when the order changed;
         *  false for unknown id, out-of-range target, or
         *  a no-op move to its own index. Pure. */
        @JvmStatic fun moveProfileToIndex(
                list: MutableList<Profile?>?,
                id: String?, toIndex: Int): Boolean {
            if (list == null || id.isNullOrEmpty()) return false
            if (toIndex < 0 || toIndex >= (list)!!.size) {
                return false
            }
            var idx: Int = -1
            var matches65: Int = 0
            for (i in (list)!!.indices) {
                var p: Profile? = (list)!!.get(i)
                if (p != null && id.equals((p)!!.id)) {
                    idx = i
                    matches65++
                }
            }
            // Finding 65: a duplicated id must not silently
            // move the last match.
            if (matches65 != 1) return false
            if (idx < 0 || idx == toIndex) return false
            var moved: Profile? = (list)!!.removeAt(idx)
            (list)!!.add(toIndex, moved)
            return true
        }
        /** Move one profile by [delta] in stored order;
         *  returns false at the ends / unknown id. Adjacent
         *  moves go through moveProfileToIndex; a larger
         *  delta keeps the historical swap. Pure. */
        @JvmStatic fun moveProfile(list: MutableList<Profile?>?,
                id: String?, delta: Int): Boolean {
            if (list == null || id.isNullOrEmpty() || delta == 0) {
                return false
            }
            var idx: Int = -1
            for (i in (list)!!.indices) {
                var p: Profile? = (list)!!.get(i)
                if (p != null && id.equals((p)!!.id)) idx = i
            }
            if (idx < 0) return false
            var target: Int = idx + delta
            if (target < 0 || target >= (list)!!.size) return false
            if (delta == 1 || delta == -1) {
                return moveProfileToIndex(list, id, target)
            }
            var tmp: Profile? = (list)!!.get(idx)
            (list)!!.set(idx, (list)!!.get(target))
            (list)!!.set(target, tmp)
            return true
        }
        /** Stored order rewritten by test results (audit
         *  #30): measured first by delay, untested keep
         *  their relative order at the end. Pure. */
        @JvmStatic fun sortByTestOrder(
                list: MutableList<Profile?>?):
                MutableList<Profile?> {
            var out: MutableList<Profile?> = ArrayList()
            if (list == null) return out
            var measured: MutableList<Profile?> = ArrayList()
            var rest: MutableList<Profile?> = ArrayList()
            for (p in list) {
                if (p == null) continue
                if ((p)!!.displayedPingMs() >= 0) measured.add(p)
                else rest.add(p)
            }
            measured.sortWith(Comparator
                .comparingInt({ p: Profile? ->
                    (pingKindRank(p))!! })
                .thenComparingLong({ p: Profile? ->
                    bestPing(p) }))
            out.addAll(measured)
            out.addAll(rest)
            return out
        }
        @JvmStatic fun sortProfiles(list: MutableList<Profile?>?, mode: String?): MutableList<Profile?>? {
            var `out`: MutableList<Profile?>? = ArrayList<Profile?>()
            if ((list == null)) {
                return `out`
            }
            __loop5@ for (p in (list)!!) {
                if ((p != null)) {
                    (`out`)!!.add(p)
                }
            }
            var m: String = (if ((mode == null)) "" else ((mode)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
            var byMode: Comparator<Profile?>? = null
            when (m) {
                SORT_PING -> {
                    byMode = ((Comparator.comparingInt({ p: Profile? -> (pingKindRank(p))!! }))!!.thenComparingLong({ p: Profile? -> bestPing(p) }))!!.thenComparing(Comparator.comparing<Profile?, String>({ p: Profile? -> naturalKey(lower((p)!!.name)) }))
                }
                SORT_NAME -> {
                    byMode = (((Comparator.comparingInt({ p: Profile? -> (if ((((p)!!.name == null) || (((p)!!.name)!!.trim { it <= ' ' })!!.isEmpty())) 1 else 0) }))!!.thenComparing(Comparator.comparing<Profile?, String>({ p: Profile? -> naturalKey(lower((p)!!.name)) })))!!.thenComparing(Comparator.comparing<Profile?, String>({ p: Profile? -> (lower((p)!!.protocol))!! })))!!.thenComparing(Comparator.comparing<Profile?, String>({ p: Profile? -> (lower((p)!!.address))!! }))
                }
                SORT_PROTOCOL -> {
                    byMode = (Comparator.comparing({ p: Profile? -> (lower((p)!!.protocol))!! }))!!.thenComparing(Comparator.comparing<Profile?, String>({ p: Profile? -> naturalKey(lower((p)!!.name)) }))
                }
                else -> {
                    return `out`
                }
            }
            (`out`)!!.sortWith(byMode)
            return `out`
        }
        /** Natural sort key (batch11-32): digit runs are
         *  zero-padded so server2 sorts before server10. */
        internal @JvmStatic fun naturalKey(v: String?): String {
            if (v == null) return ""
            var sb: StringBuilder? = StringBuilder()
            var i: Int = 0
            while (i < (v)!!.length) {
                var c: Char = (v)!![i]
                if (c in '0'..'9') {
                    var j: Int = i
                    while (j < (v)!!.length && (v)!![j] in '0'..'9') j++
                    var num: String? = (v)!!.substring(i, j)
                        .trimStart('0')
                    if ((num)!!.isEmpty()) num = "0"
                    (sb)!!.append((num)!!.length.toString()
                        .padStart(3, '0')).append(num)
                    i = j
                } else {
                    (sb)!!.append(c); i++
                }
            }
            return (sb)!!.toString()
        }
        @JvmStatic fun pingKindRank(p: Profile?): Int {
            if (((p == null) || ((p)!!.displayedPingMs() < (0).toLong()))) {
                return 2
            }
            return (if ("tcp".equals((p)!!.displayedPingKind())) 1 else 0)
        }
        @JvmStatic fun bestPing(p: Profile?): Long {
            if ((p == null)) {
                return java.lang.Long.MAX_VALUE
            }
            var shown: Long = (p)!!.displayedPingMs()
            return (if ((shown >= (0).toLong())) shown else java.lang.Long.MAX_VALUE)
        }
        @JvmStatic fun anyMeasured(list: MutableList<Profile?>?): Boolean {
            if ((list == null)) {
                return false
            }
            __loop6@ for (p in (list)!!) {
                if ((bestPing(p) != java.lang.Long.MAX_VALUE)) {
                    return true
                }
            }
            return false
        }
        @JvmStatic fun groupProfiles(sorted: MutableList<Profile?>?, mode: String?, favoriteIds: MutableSet<String?>?, subIds: MutableList<String?>?): LinkedHashMap<String?, MutableList<Profile?>?>? {
            var groups: LinkedHashMap<String?, MutableList<Profile?>?>? = LinkedHashMap<String?, MutableList<Profile?>?>()
            if ((sorted == null)) {
                return groups
            }
            var m: String = (if ((mode == null)) "" else ((mode)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
            if ("protocol".equals(m)) {
                __loop7@ for (p in (sorted)!!) {
                    if ((p == null)) {
                        continue@__loop7
                    }
                    // Group by real protocol, not badge
                    // (batch4-7): VLESS-TCP/WS stay together.
                    ((groups)!!.computeIfAbsent(
                        ((p)!!.protocol ?: "").uppercase(Locale.ROOT),
                        { k -> ArrayList() }))!!.add(p)
                }
                return groups
            }
            if ("favorites".equals(m)) {
                (groups)!!.put("__fav", ArrayList<Profile?>())
            }
            if ((subIds != null)) {
                __loop8@ for (id in (subIds)!!) {
                    if (((id != null) && !((id)!!.isEmpty()))) {
                        (groups)!!.put(id, ArrayList<Profile?>())
                    }
                }
            }
            (groups)!!.put("", ArrayList<Profile?>())
            __loop9@ for (p in (sorted)!!) {
                if ((p == null)) {
                    continue@__loop9
                }
                if ((("favorites".equals(m) && (favoriteIds != null)) && (favoriteIds)!!.contains(((p)!!.id)!!))) {
                    ((groups)!!.`get`("__fav"))!!.add(p)
                } else {
                    var key: String? = (if ((groups)!!.containsKey((p)!!.subscriptionId)) (p)!!.subscriptionId else "")
                    ((groups)!!.`get`(key))!!.add(p)
                }
            }
            return groups
        }
        internal @JvmStatic fun invalidIssues(p: Profile?): MutableList<String?>? {
            var iss: MutableList<String?>? = ArrayList<String?>()
            if ((((p)!!.id == null) || ((p)!!.id)!!.isEmpty())) {
                (iss)!!.add("missing-id")
            }
            var noAddr: Boolean = ("aether".equals((p)!!.protocol) || "custom".equals((p)!!.protocol))
            if ((((((p)!!.address == null) || ((p)!!.address)!!.isEmpty())) && !(noAddr))) {
                (iss)!!.add("missing-address")
            }
            if ((((((p)!!.port < 1) || ((p)!!.port > 65535))) && !(noAddr))) {
                (iss)!!.add("bad-port")
            }
            var c: String? = (p)!!.connectability()
            if ((((!((p)!!.isConnectable()) && (c != null)) && (c)!!.startsWith("invalid")) && !((iss)!!.contains((c)!!)))) {
                (iss)!!.add(c)
            }
            return iss
        }
        @JvmStatic fun planCleanup(list: MutableList<Profile?>?): Organize.CleanupPlan? {
            var plan: Organize.CleanupPlan? = Organize.CleanupPlan()
            if ((list == null)) {
                return plan
            }
            var issues: MutableMap<Profile?, MutableList<String?>?>? = IdentityHashMap<Profile?, MutableList<String?>?>()
            __loop10@ for (p in (list)!!) {
                if ((p == null)) {
                    continue@__loop10
                }
                var iss: MutableList<String?>? = invalidIssues(p)
                if (!((iss)!!.isEmpty())) {
                    (issues)!!.put(p, iss)
                }
            }
            var plannedDuplicate: MutableMap<Profile?, Int?>? = IdentityHashMap<Profile?, Int?>()
            var byId: MutableMap<String?, MutableList<Profile?>?>? = LinkedHashMap<String?, MutableList<Profile?>?>()
            __loop11@ for (p in (list)!!) {
                if ((((p == null) || ((p)!!.id == null)) || ((p)!!.id)!!.isEmpty())) {
                    continue@__loop11
                }
                ((byId)!!.computeIfAbsent((p)!!.id, { k -> ArrayList() }))!!.add(p)
            }
            __loop12@ for (group in ((byId)!!.values)!!) {
                if (((group)!!.size < 2)) {
                    continue@__loop12
                }
                var keeper: Profile? = null
                __loop13@ for (p in (group)!!) {
                    if (((keeper == null) || (keeperScore(p, issues) > keeperScore(keeper, issues)))) {
                        keeper = p
                    }
                }
                var keeperSeen = false
                __loop14@ for (p in (group)!!) {
                    if (p == keeper && !keeperSeen) { keeperSeen = true; continue@__loop14 }
                    // Preserve user name/provenance of the copy
                    // being removed on the keeper (P3-62).
                    if (keeper != null && p != null) {
                        mergeFlagsInto(keeper, p)
                    }
                    (plannedDuplicate)!!.merge(p, 1) { x, y -> x + y }
                }
            }
            __loop15@ for (p in (list)!!) {
                if ((p == null)) {
                    continue@__loop15
                }
                var dupLeft: Int = (plannedDuplicate)!!.getOrDefault(p, 0)!!
                var dup: Boolean = dupLeft > 0
                if (dup) (plannedDuplicate)!!.put(p, dupLeft - 1)
                var iss: MutableList<String?>? = (issues)!!.`get`(p)
                if ((!(dup) && (iss == null))) {
                    continue@__loop15
                }
                var reason: String? = (if ((dup && (iss != null))) "duplicate+invalid" else (if (dup) "duplicate" else "invalid"))
                ((plan)!!.entries)!!.add(Organize.CleanupEntry(p, reason, (if ((iss == null)) ArrayList() else ArrayList(iss))))
                ((plan)!!.toRemove)!!.add(p)
                if (dup) {
                    ((plan)!!.duplicates)!!.add(p)
                }
                if ((iss != null)) {
                    ((plan)!!.invalid)!!.add(p)
                }
            }
            return plan
        }
        private @JvmStatic fun keeperScore(p: Profile?, issues: MutableMap<Profile?, MutableList<String?>?>?): Long {
            var score: Long = (0).toLong()
            if (!((issues)!!.containsKey(p))) {
                score = (score + (1L shl 40))
            }
            if ("1".equals((p)!!.`param`("userName"))) {
                score = (score + (1L shl 24))
            }
            if ((p)!!.manual) {
                score = (score + (1L shl 16))
            }
            if (!(((p)!!.subscriptionId ?: "").isEmpty())) {
                score = (score + (1L shl 8))
            }
            var ping: Long = (if (((p)!!.pingMs < (0).toLong())) 60000L else Math.min((p)!!.pingMs, 60000L))
            score = (score + (60000L - ping))
            return score
        }
        @JvmStatic fun applyCleanup(list: MutableList<Profile?>?, plan: Organize.CleanupPlan?): Int {
            if (((list == null) || (plan == null))) {
                return 0
            }
            var remove: MutableMap<Profile?, Int?>? = IdentityHashMap<Profile?, Int?>()
            __loop16@ for (p in ((plan)!!.toRemove)!!) {
                if ((p != null)) {
                    (remove)!!.merge(p, 1) { x, y -> x + y }
                }
            }
            var before: Int = (list)!!.size
            (list)!!.removeIf({ p ->
                var left: Int = if (p == null) 0 else (remove)!!.getOrDefault(p, 0)!!
                if (left <= 0) false else { (remove)!!.put(p, left - 1); true }
            })
            return (before - (list)!!.size)
        }
        @JvmStatic fun upsertById(fresh: MutableList<Profile?>?, saved: Profile?, replaceId: String?): Boolean {
            if (((fresh == null) || (saved == null))) {
                return false
            }
            var i____loop17: Int = 0
            __loop17@ while ((i____loop17 < (fresh)!!.size)) {
                var p: Profile? = (fresh)!!.`get`(i____loop17)
                if (((((p != null) && (replaceId != null)) && !((replaceId)!!.isEmpty())) && (replaceId)!!.equals((p)!!.id))) {
                    var j____loop18: Int = ((fresh)!!.size - 1)
                    __loop18@ while ((j____loop18 >= 0)) {
                        if (((((j____loop18 != i____loop17) && ((fresh)!!.`get`(j____loop18) != null)) && ((saved)!!.id != null)) && ((saved)!!.id)!!.equals(((fresh)!!.`get`(j____loop18))!!.id))) {
                            (fresh)!!.removeAt(j____loop18)
                        }
                        j____loop18--
                    }
                    // Removals before the target shifted it left;
                    // recompute instead of overwriting a neighbour
                    // or running off the end (audit v3.02).
                    var k____loop18b: Int = 0
                    __loop18b@ while ((k____loop18b < (fresh)!!.size)) {
                        var q: Profile? = (fresh)!!.`get`(k____loop18b)
                        if (((q != null) && (replaceId)!!.equals((q)!!.id))) {
                            (fresh)!!.`set`(k____loop18b, saved)
                            return true
                        }
                        k____loop18b++
                    }
                    (fresh)!!.add(saved)
                    return true
                }
                i____loop17++
            }
            var i____loop19: Int = 0
            __loop19@ while ((i____loop19 < (fresh)!!.size)) {
                var p: Profile? = (fresh)!!.`get`(i____loop19)
                if ((((p != null) && ((saved)!!.id != null)) && ((saved)!!.id)!!.equals((p)!!.id))) {
                    (fresh)!!.`set`(i____loop19, saved)
                    return true
                }
                i____loop19++
            }
            if (((fresh)!!.size >= StoreData.MAX_PROFILES)) {
                return false
            }
            (fresh)!!.add(saved)
            return false
        }
        @JvmStatic fun removeByIds(fresh: MutableList<Profile?>?, ids: MutableSet<String?>?): Int {
            if ((((fresh == null) || (ids == null)) || (ids)!!.isEmpty())) {
                return 0
            }
            var before: Int = (fresh)!!.size
            (fresh)!!.removeIf({ p -> ((p != null) && ((p)!!.id != null && (ids)!!.contains((p)!!.id))) })
            return (before - (fresh)!!.size)
        }
        @JvmStatic fun applyCleanupFresh(fresh: MutableList<Profile?>?, confirmed: Organize.CleanupPlan?): Int {
            if (((fresh == null) || (confirmed == null))) {
                return 0
            }
            var confirmedCounts: MutableMap<String?, Int?>? = java.util.HashMap<String?, Int?>()
            __loop20@ for (e in ((confirmed)!!.entries)!!) {
                if (((e)!!.profile == null)) {
                    continue@__loop20
                }
                var id: String? = (if ((((e)!!.profile)!!.id == null)) "" else ((e)!!.profile)!!.id)
                (confirmedCounts)!!.merge(((id + "|") + (e)!!.reason), 1, { x: Int, y: Int -> x + y })
            }
            if ((confirmedCounts)!!.isEmpty()) {
                return 0
            }
            var now: Organize.CleanupPlan? = planCleanup(fresh)
            var remove: MutableSet<Profile?>? = java.util.Collections.newSetFromMap(IdentityHashMap<Profile?, Boolean>())
            __loop21@ for (e in ((now)!!.entries)!!) {
                if (((e)!!.profile == null)) {
                    continue@__loop21
                }
                var id: String? = (if ((((e)!!.profile)!!.id == null)) "" else ((e)!!.profile)!!.id)
                var key: String? = ((id + "|") + (e)!!.reason)
                var left: Int = ((confirmedCounts)!!.getOrDefault(key, 0))!!
                if ((left > 0)) {
                    (confirmedCounts)!!.put(key, (left - 1))
                    (remove)!!.add((e)!!.profile)
                }
            }
            var before: Int = (fresh)!!.size
            (fresh)!!.removeIf({ p -> ((p != null) && (remove)!!.contains((p)!!)) })
            return (before - (fresh)!!.size)
        }
        /**
             * Merge an import (backup restore) into the existing list, deduping
             * by canonical id. Neither input list is mutated; the result shares
             * Profile instances. When an incoming profile duplicates an existing
             * one, the existing instance is kept — so its manual/subscription
             * and ping values survive — and only its name is refreshed from the
             * import when the import carries a different non-empty name.
             * Duplicates inside either input collapse the same way (manual flag
             * OR-merged, best measured ping kept). Profiles with an empty id
             * cannot be matched and are always kept as unique entries.
             */
        @JvmStatic fun mergeImport(existing: MutableList<Profile?>?, incoming: MutableList<Profile?>?): Organize.MergeResult? {
            var r: Organize.MergeResult? = Organize.MergeResult()
            var byId: MutableMap<String?, Profile?>? = HashMap<String?, Profile?>()
            var existingIds: MutableSet<String?>? = java.util.HashSet<String?>()
            if ((existing != null)) {
                __loop22@ for (p in (existing)!!) {
                    if ((p == null)) {
                        continue@__loop22
                    }
                    if ((((p)!!.id == null) || ((p)!!.id)!!.isEmpty())) {
                        ((r)!!.profiles)!!.add(p)
                        continue@__loop22
                    }
                    (existingIds)!!.add((p)!!.id)
                    var kept: Profile? = (byId)!!.`get`((p)!!.id)
                    if ((kept == null)) {
                        (byId)!!.put((p)!!.id, p)
                        ((r)!!.profiles)!!.add(p)
                    } else {
                        mergeFlagsInto(kept, p)
                    }
                }
            }
            if ((incoming != null)) {
                __loop23@ for (p in (incoming)!!) {
                    if ((p == null)) {
                        continue@__loop23
                    }
                    if ((((p)!!.id == null) || ((p)!!.id)!!.isEmpty())) {
                        if ((((r)!!.profiles)!!.size >= StoreData.MAX_PROFILES)) {
                            (r)!!.capped++
                            continue@__loop23
                        }
                        ((r)!!.profiles)!!.add(p)
                        (r)!!.added++
                        continue@__loop23
                    }
                    var kept: Profile? = (byId)!!.`get`((p)!!.id)
                    if ((kept == null)) {
                        // Cap at merge, not silently at next decode
                        // after restart (audit v2.30).
                        if ((((r)!!.profiles)!!.size >= StoreData.MAX_PROFILES)) {
                            (r)!!.capped++
                            continue@__loop23
                        }
                        (byId)!!.put((p)!!.id, p)
                        ((r)!!.profiles)!!.add(p)
                        (r)!!.added++
                    } else {
                        (r)!!.duplicates++
                        // Duplicates inside incoming collapse like
                        // existing ones (audit v2.71): manual flag and
                        // best ping must survive, or a restored manual
                        // copy is lost to the subscription copy.
                        mergeFlagsInto(kept, p)
                        // A user rename on the existing copy wins
                        // over the import name (P3-62); mergeFlags
                        // already adopted an incoming user rename.
                        if (!"1".equals((kept)!!.`param`("userName"))
                                && (((p)!!.name != null) && !((((p)!!.name)!!.trim { it <= ' ' })!!.isEmpty())) && !(((p)!!.name)!!.equals((kept)!!.name))) {
                            (kept)!!.name = (p)!!.name
                            (r)!!.updated++
                        }
                    }
                }
            }
            return r
        }
        private @JvmStatic fun mergeFlagsInto(kept: Profile?, other: Profile?) {
            (kept)!!.manual = ((kept)!!.manual || (other)!!.manual)
            // User rename (name + userName flag) is never lost
            // to a subscription/import copy (P3-62).
            if ("1".equals((other)!!.`param`("userName"))
                    && !"1".equals((kept)!!.`param`("userName"))
                    && !(((other)!!.name ?: "").trim { it <= ' ' }.isEmpty())) {
                (kept)!!.name = (other)!!.name
                ((kept)!!.params)!!.put("userName", "1")
            }
            // Provenance: fill gaps, never overwrite a known
            // owning subscription with an unknown one.
            if (((kept)!!.subscriptionId ?: "").isEmpty()
                    && !(((other)!!.subscriptionId ?: "").isEmpty())) {
                (kept)!!.subscriptionId = (other)!!.subscriptionId
            }
            if (((kept)!!.subscription ?: "").isEmpty()
                    && !(((other)!!.subscription ?: "").isEmpty())) {
                (kept)!!.subscription = (other)!!.subscription
            }
            // freeAlsoIn provenance union.
            var alsoKept: String = (kept)!!.`param`("freeAlsoIn") ?: ""
            var alsoOther: String = (other)!!.`param`("freeAlsoIn") ?: ""
            if (alsoOther.isNotEmpty()) {
                var parts: MutableList<String> = ArrayList()
                for (x in (alsoKept + "," + alsoOther).split(",")) {
                    var t: String = x.trim { it <= ' ' }
                    if (t.isNotEmpty() && !parts.contains(t)) parts.add(t)
                }
                ((kept)!!.params)!!.put("freeAlsoIn",
                    parts.joinToString(", "))
            }
            if ((((other)!!.pingMs >= (0).toLong()) && ((((kept)!!.pingMs < (0).toLong()) || ((other)!!.pingMs < (kept)!!.pingMs))))) {
                (kept)!!.pingMs = (other)!!.pingMs
            }
            if ((((other)!!.tcpPingMs >= (0).toLong()) && ((((kept)!!.tcpPingMs < (0).toLong()) || ((other)!!.tcpPingMs < (kept)!!.tcpPingMs))))) {
                (kept)!!.tcpPingMs = (other)!!.tcpPingMs
            }
            if (((kept)!!.lastPingKind ?: "").isEmpty()
                    && !(((other)!!.lastPingKind ?: "").isEmpty())) {
                (kept)!!.lastPingKind = (other)!!.lastPingKind
            }
        }
        private @JvmStatic fun lower(s: String?): String? {
            return normalizeSearch(s)
        }
    }
}
