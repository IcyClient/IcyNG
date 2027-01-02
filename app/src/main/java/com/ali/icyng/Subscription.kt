package com.ali.icyng

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.util.ArrayList
import java.util.HashMap
import java.util.HashSet
import java.util.LinkedHashMap
import java.util.Locale

/**
 * Multi-subscription model + pure merge/header/due logic (JVM-testable).
 * A refresh is non-destructive: manual and selected profiles always
 * survive; only profiles owned by the refreshed subscription that
 * vanished from the new body are removed.
 */
open class Subscription {
    @JvmField var id: String? = ""
    @JvmField var url: String? = ""
    @JvmField var title: String? = ""
    // profile-title header or user label
    @JvmField var announce: String? = ""
    // announce header (decoded)
    @JvmField var supportUrl: String? = ""
    // support-url header
    @JvmField var webPageUrl: String? = ""
    // profile-web-page-url header
    @JvmField var uploadBytes: Long = (-(1)).toLong()
    // subscription-userinfo
    @JvmField var downloadBytes: Long = (-(1)).toLong()
    @JvmField var totalBytes: Long = (-(1)).toLong()
    // 0/-1 = unlimited/unknown
    @JvmField var expireAtSec: Long = (-(1)).toLong()
    // epoch seconds, -1 unknown, 0 never
    @JvmField var updateIntervalHours: Long = (-(1)).toLong()
    // profile-update-interval
    @JvmField var lastUpdatedAt: Long = (0).toLong()
    // epoch ms
    @JvmField var autoUpdate: Boolean = true
    /** PattNG enabled flag: a disabled subscription is
     *  never auto-refreshed/scheduled and a manual refresh
     *  is refused explicitly; its profiles stay stored. */
    @JvmField var enabled: Boolean = true
    @JvmField var lastError: String? = ""
    @JvmField var lastAttemptAt: Long = 0L
    @JvmField var consecutiveFailures: Int = 0
    @JvmField var nextRetryAt: Long = 0L
    /** Backoff 15m,30m,1h,2h,4h,cap 6h (vc309/312). Manual
     *  refresh stays immediate: it never checks nextRetryAt.
     *  Kept in sync with failCount/nextRetryAtMs below. */
    open fun recordFailure309(nowMs: Long) {
        lastAttemptAt = nowMs
        consecutiveFailures = Math.min(consecutiveFailures + 1, 32)
        var mins = when (consecutiveFailures) { 1->15L; 2->30L; 3->60L; 4->120L; 5->240L; else->360L }
        nextRetryAt = nowMs + mins * 60000L
        failCount = consecutiveFailures
        nextRetryAtMs = nextRetryAt
    }
    open fun recordSuccess309(nowMs: Long) {
        lastAttemptAt = nowMs; consecutiveFailures = 0; nextRetryAt = 0L
        failCount = 0; nextRetryAtMs = 0L
    }
    @JvmField var quotaPeriod: String? = ""
    // daily|weekly|monthly|... from headers
    @JvmField var deviceLimit: Int = -(1)
    // from headers when the panel sends it
    // ---- user edit fields (owner: full subscription editing).
    // User values win over response headers on every refresh.
    @JvmField var userTitle: String? = ""
    // explicit name; header never overwrites
    @JvmField var userAgent: String? = ""
    // "" = default IcyNG UA
    @JvmField val customHeaders: LinkedHashMap<String?, String?>? = LinkedHashMap<String?, String?>()
    @JvmField var filterInclude: String? = ""
    // comma keywords, any match keeps
    @JvmField var filterExclude: String? = ""
    // comma keywords, any match drops
    /** Regex filters (PattNG filter shape, split in two):
     *  include must match, exclude must not. Matched
     *  against name + protocol + address:port + badge.
     *  Invalid regex is a validateEdit error and, if it
     *  reaches fetch anyway, keeps nothing (fail closed
     *  via filter-emptied merge protection). */
    @JvmField var filterRegexInclude: String? = ""
    @JvmField var filterRegexExclude: String? = ""
    @JvmField var overrideAddress: String? = ""
    // dial address for every profile
    @JvmField var overridePort: Int = 0
    // 0 = keep profile port
    @JvmField var userIntervalHours: Long = (-(1)).toLong()
    // -1 = header/default interval
    @JvmField var allowInsecureHttp: Boolean = false
    // explicit user opt-in only
    @JvmField var fetchProxyId: String? = ""
    // entry proxy profile id for fetching (reaudit 25:
    // no engine can be started for an arbitrary profile
    // from the fetcher, so a non-empty value fails closed
    // in SubscriptionFetcher instead of silently fetching
    // direct/session; field kept for stored-data compat)
    @JvmField var exitProxyId: String? = ""
    // exit node profile id (Aether exit)
    /** Fields cut to their cap on header apply (audit v3.02):
     *  truncation is disclosed, never silent. Transient. */
    @JvmField var truncatedFields: Int = 0
    /** Persistent refresh-failure backoff (audit v3.04 third
     *  pass): a broken subscription used to refetch every
     *  minute forever. failCount/nextRetryAtMs survive
     *  restart; delay doubles 5m..6h cap (row 14 floor). */
    @JvmField var failCount: Int = 0
    @JvmField var nextRetryAtMs: Long = 0L
    open fun recordRefreshFailure(nowMs: Long) {
        failCount = Math.min(failCount + 1, 100000)
        nextRetryAtMs = nowMs + backoffMs(failCount)
        lastAttemptAt = nowMs
        consecutiveFailures = Math.min(failCount, 32)
        nextRetryAt = nextRetryAtMs
    }
    open fun recordRefreshSuccess() {
        failCount = 0
        nextRetryAtMs = 0L
        consecutiveFailures = 0
        nextRetryAt = 0L
    }
    /** Fetch-settings fingerprint (audit v3.04 third pass):
     *  everything that shapes the request/filter/merge. A
     *  change during a fetch invalidates that fetch. */
    open fun settingsFingerprint(): String {
        val sb = StringBuilder()
        fun add(v: String?) {
            val s = v ?: ""
            sb.append(s.length).append(':').append(s).append('|')
        }
        add(url); add(userAgent); add(filterInclude)
        add(filterExclude); add(filterRegexInclude)
        add(filterRegexExclude); add(overrideAddress)
        sb.append(enabled).append('|')
        sb.append(overridePort).append('|')
        add(exitProxyId); add(fetchProxyId)
        sb.append(allowInsecureHttp).append('|')
        val keys = (customHeaders?.keys ?: emptySet())
            .filterNotNull().sorted()
        for (k in keys) { add(k); add(customHeaders?.get(k)) }
        return Profile.sha256Hex(sb.toString()) ?: ""
    }
    constructor() {
    }
    constructor(url: String?) {
        this.url = (if ((url == null)) "" else (url)!!.trim { it <= ' ' })
        this.id = idForUrl(this.url)
    }
    /** Resolve a URL being added against stored subscriptions
         *  (audit v2.76): same URL returns the stored record; a
         *  different URL whose derived id collides with a stored
         *  record (the stored one was edited away from this URL,
         *  keeping its stable id) gets a fresh unique id instead of
         *  hijacking/overwriting the edited subscription, so the
         *  previous URL can be added again as its own subscription. */
    /** Edit name/link in place with a STABLE id: profiles owned
         *  by this subscription stay owned after a URL change, so a
         *  refresh replaces them instead of leaving the previous
         *  ones behind as orphans. Link must be HTTPS unless the
         *  user explicitly opted into insecure HTTP. Returns error
         *  code or "" (nothing changes on error). */
    open fun editNameAndUrl(newTitle: String?, newUrl: String?): String? {
        var u: String = (if ((newUrl == null)) "" else (newUrl)!!.trim { it <= ' ' })
        var err: String? = validateUrl(u, allowInsecureHttp)
        if (!((err)!!.isEmpty())) {
            return err
        }
        if ((newTitle != null)) {
            var cleanTitle: String? =
                Profile.sanitizeName((newTitle)!!.trim { it <= ' ' })
            // Overlong user title is rejected, never silently
            // cut (audit v3.02); nothing changes on error.
            if (((cleanTitle)!!.length > 120)) return "title-too-long"
            userTitle = cleanTitle
        }
        if (!((u)!!.equals(url))) {
            // New panel: old quota/expiry/title must not carry
            // over, and auto-refresh is due now (v2.78).
            title = ""
            announce = ""
            supportUrl = ""
            webPageUrl = ""
            uploadBytes = (-(1)).toLong()
            downloadBytes = (-(1)).toLong()
            totalBytes = (-(1)).toLong()
            expireAtSec = (-(1)).toLong()
            updateIntervalHours = (-(1)).toLong()
            lastUpdatedAt = (0).toLong()
            lastError = ""
            quotaPeriod = ""
            deviceLimit = -(1)
            failCount = 0
            nextRetryAtMs = 0L
            lastAttemptAt = 0L
            consecutiveFailures = 0
            nextRetryAt = 0L
        }
        url = u
        if (((id == null) || (id)!!.isEmpty())) {
            id = idForUrl(u)
        }
        return ""
    }
    open fun isHttp(): Boolean {
        return ((url)!!.lowercase(Locale.ROOT))!!.startsWith("http://")
    }
    open fun usedBytes(): Long {
        if (((uploadBytes < (0).toLong()) && (downloadBytes < (0).toLong()))) {
            return (-(1)).toLong()
        }
        var u: Long = Math.max((0).toLong(), uploadBytes)
        var d: Long = Math.max((0).toLong(), downloadBytes)
        return if (u > Long.MAX_VALUE - d) Long.MAX_VALUE else u + d
    }
    open fun remainingBytes(): Long {
        if (((totalBytes <= (0).toLong()) || (usedBytes() < (0).toLong()))) {
            return (-(1)).toLong()
        }
        return Math.max((0).toLong(), (totalBytes - usedBytes()))
    }
    open fun isExpired(nowSec: Long): Boolean {
        val exp = clampExpireSec(expireAtSec)
        return ((exp > (0).toLong()) && (nowSec > exp))
    }
    /** Expiry epoch ms, overflow-safe (audit v3.04 third
     *  pass): expireAtSec * 1000 wrapped for huge panel
     *  values and showed a bogus date. */
    open fun expireAtMs(): Long {
        val exp = clampExpireSec(expireAtSec)
        return if (exp <= 0L) 0L else exp * 1000L
    }
    /** Used quota percent 0..100, or -1 when unknown/unlimited. */
    open fun quotaPercent(): Int {
        if (((totalBytes <= (0).toLong()) || (usedBytes() < (0).toLong()))) {
            return -(1)
        }
        var used: Long = usedBytes()
        if ((used >= totalBytes)) {
            return 100
        }
        // Overflow-safe (used*100 wraps on huge panel values).
        var pct: Long = ((((used).toDouble() * 100.0) / (totalBytes).toDouble())).toLong()
        return (Math.max((0).toLong(), Math.min((100).toLong(), pct))).toInt()
    }
    /** Whole days until expiry; -1 unknown/never, negative = expired. */
    open fun daysLeft(nowSec: Long): Long {
        val exp = clampExpireSec(expireAtSec)
        if ((exp <= (0).toLong())) {
            return (-(1)).toLong()
        }
        val now = Math.max(-MAX_EXPIRE_SEC,
            Math.min(nowSec, MAX_EXPIRE_SEC))
        var diff: Long = (exp - now)
        if ((diff < (0).toLong())) {
            return (-(1) - (((-(diff) - 1)) / 86400L))
        }
        // batch4-41: under a day left is 1 day, not 0.
        return ((diff + 86399L) / 86400L)
    }
    open fun isExpiringSoon(nowSec: Long): Boolean {
        var d: Long = daysLeft(nowSec)
        return ((d >= (0).toLong()) && (d <= (7).toLong()))
    }
    open fun isQuotaLow(): Boolean {
        var p: Int = quotaPercent()
        return (p >= 90)
    }
    open fun displayTitle(): String? {
        if (((userTitle != null) && !(((userTitle)!!.trim { it <= ' ' })!!.isEmpty()))) {
            return cap(Profile.sanitizeName((userTitle)!!.trim { it <= ' ' }), 120)
        }
        if (!((title)!!.isEmpty())) {
            // batch8-priv6: header title may be a token URL;
            // sanitize + cap, never show it raw.
            var t8: String? = cap(Profile.sanitizeName((title)!!.trim { it <= ' ' }), 120)
            if (!((t8)!!.lowercase(Locale.ROOT).contains("://"))) return t8
        }
        // Common "#Title" URL fragment (MITM/Serverless/free).
        var hash: Int = (if ((url == null)) -(1) else (url)!!.indexOf('#'))
        if (((hash >= 0) && ((hash + 1) < (url)!!.length))) {
            try {
                var frag: String = (java.net.URLDecoder.decode((url)!!.substring((hash + 1)), "UTF-8"))!!.trim { it <= ' ' }
                if (!((frag)!!.isEmpty())) {
                    return cap(Profile.sanitizeName(frag), 120)
                }
            } catch (ignored: Exception) {
            }
        }
        try {
            var host: String? = java.net.URI(url).getHost()
            // batch8-priv6: never fall back to the full token URL.
            return (if (((host == null) || (host)!!.isEmpty())) "subscription" else host)
        } catch (e: Exception) {
            return "subscription"
        }
    }
    private fun capCounted(v: String?, max: Int): String? {
        if (v != null && v.length > max) truncatedFields++
        return cap(v, max)
    }
    /** Apply response headers (keys case-insensitive). Unknown headers ignored. */
    open fun applyHeaders(headers: MutableMap<String?, String?>?, authoritative: Boolean = false) {
        if ((headers == null)) {
            return
        }
        var h: MutableMap<String?, String?>? = HashMap<String?, String?>()
        __loop1@ for (e in ((headers)!!.entries)!!) {
            if ((((e)!!.key != null) && ((e)!!.value != null))) {
                (h)!!.put((((e)!!.key)!!.lowercase(Locale.ROOT))!!.trim { it <= ' ' }, ((e)!!.value)!!.trim { it <= ' ' })
            }
        }
        var info: String? = (h)!!.`get`("subscription-userinfo")
        if ((info == null) && authoritative) {
            // F8: authoritative refresh without userinfo clears stale quota.
            uploadBytes = (-(1)).toLong(); downloadBytes = (-(1)).toLong()
            totalBytes = (-(1)).toLong(); expireAtSec = (-(1)).toLong()
        }
        if ((info != null)) {
            var seenInfoKeys = HashSet<String?>()
            __loop2@ for (part in (java.util.regex.Pattern.compile(";").split((info)!!))!!) {
                var kv: Array<String?>? = java.util.regex.Pattern.compile("=").split(((part)!!.trim { it <= ' ' })!!, 2)
                if (((kv)!!.size != 2)) {
                    continue@__loop2
                }
                // qa vc31200: first occurrence wins even when it
                // is malformed; a later duplicate must not replace it.
                if (!seenInfoKeys.add((((kv)!![0])!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))) continue@__loop2
                var rawV: String = ((kv)!![1])!!.trim { it <= ' ' }
                var v: Long = parseLong(rawV)
                // Present-but-empty field resets that field (F8);
                // absent/negative/malformed keeps last-known good
                // value (established v2.22 behavior).
                if ((v < (0).toLong()) && !((rawV)!!.isEmpty())) {
                    continue@__loop2
                }
                if ((rawV)!!.isEmpty()) {
                    v = (-(1)).toLong()
                }
                when ((((kv)!![0])!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)) {
                    "upload" -> {
                        uploadBytes = v
                    }
                    "download" -> {
                        downloadBytes = v
                    }
                    "total" -> {
                        totalBytes = v
                    }
                    "expire" -> {
                        expireAtSec = clampExpireSec(v)
                    }
                    else -> {
                    }
                }
            }
        }
        var t: String? = (h)!!.`get`("profile-title")
        if ((t != null)) {
            // F8: present-but-empty title clears the stale panel
            // title; absent keeps last-known unless authoritative.
            if (((decodeHeaderText(t))!!.length > 120)) truncatedFields++
            title = if ((t)!!.isEmpty()) "" else cap(Profile.sanitizeName(decodeHeaderText(t)), 120)
        } else if (authoritative) {
            title = ""
        }
        // Absent header keeps prior value in a partial apply;
        // an AUTHORITATIVE refresh clears stale announce/support
        // too (audit v3.04 third pass), like title/quota.
        // Present-but-empty always clears.
        var a: String? = (h)!!.`get`("announce")
        if ((a != null)) {
            if (((decodeHeaderText(a))!!.length > 500)) truncatedFields++
            announce = cap(Profile.sanitizeName(decodeHeaderText(a)), 500)
        } else if (authoritative) {
            announce = ""
        }
        var su: String? = (h)!!.`get`("support-url")
        if ((su != null)) {
            supportUrl = (if (((((su)!!.length <= 500) && (su)!!.startsWith("https://")) && (validateUrl(su))!!.isEmpty())) su else { if ((su)!!.isNotEmpty()) truncatedFields++; "" })
        } else if (authoritative) {
            supportUrl = ""
        }
        var wp: String? = (h)!!.`get`("profile-web-page-url")
        if ((wp != null)) {
            webPageUrl = (if (((((wp)!!.length <= 500) && (wp)!!.startsWith("https://")) && (validateUrl(wp))!!.isEmpty())) wp else { if ((wp)!!.isNotEmpty()) truncatedFields++; "" })
        } else if (authoritative) {
            webPageUrl = ""
        }
        var qp: String? = firstOf(h, "quota-period", "profile-quota-period", "subscription-quota-period", "x-quota-period")
        if ((qp != null)) {
            quotaPeriod = capCounted(qp, 64)
        } else if (((h)!!.containsKey("quota-period") || (h)!!.containsKey("profile-quota-period") || (h)!!.containsKey("subscription-quota-period") || (h)!!.containsKey("x-quota-period"))) {
            // F8: present-but-empty quota header clears stale value.
            quotaPeriod = ""
        } else if (authoritative) {
            quotaPeriod = ""
        }
        var dl: String? = firstOf(h, "device-limit", "x-device-limit", "profile-device-limit")
        if ((dl != null)) {
            var dlv: Long = parseLong(dl)
            deviceLimit = (if ((dlv < (0).toLong())) -(1) else (Math.min(dlv, (100000).toLong())).toInt())
        } else if (authoritative) {
            deviceLimit = -(1)
        }
        var iv: String? = (h)!!.`get`("profile-update-interval")
        if ((iv != null)) {
            var v: Long = parseLong(iv)
            // F8: zero/negative/malformed interval is an explicit
            // panel reset to the default, not a stale keep; a huge
            // interval is clamped to 720h (v3.01).
            updateIntervalHours = (if ((v > (0).toLong())) Math.min(v, (720).toLong()) else (-(1)).toLong())
        } else if (authoritative) {
            updateIntervalHours = (-(1)).toLong()
        }
        // Present-but-empty userinfo clears stale quota/expiry
        // (F8); absent keeps last-known unless authoritative.
        if (((info != null) && (info)!!.isEmpty())) {
            uploadBytes = (-(1)).toLong()
            downloadBytes = (-(1)).toLong()
            totalBytes = (-(1)).toLong()
            expireAtSec = (-(1)).toLong()
        }
    }
    /** Header text may be plain or "base64:...." (common subscription convention). */
    /** Auto-refresh due check. Interval: header value, else default 24h;
         *  clamped to [1h, 30d]. Never-updated subscriptions are due. */
    open fun isDue(nowMs: Long): Boolean {
        if (!enabled) {
            return false
        }
        if (!(autoUpdate)) {
            return false
        }
        if (nextRetryAtMs > nowMs) {
            return false
        }
        if (nextRetryAt > nowMs) return false
        if ((lastUpdatedAt <= (0).toLong())) {
            return true
        }
        var hours: Long = effectiveIntervalHours()
        var base4: Long = Math.min(lastUpdatedAt, nowMs)
        return ((nowMs - base4) >= (hours * 3600000L))
    }
    /** User-set interval wins over the panel header, else 24h. */
    open fun effectiveIntervalHours(): Long {
        var h: Long = (if ((userIntervalHours > (0).toLong())) userIntervalHours else (if ((updateIntervalHours > (0).toLong())) updateIntervalHours else (24).toLong()))
        return Math.max((1).toLong(), Math.min(h, ((24 * 30)).toLong()))
    }
    open fun nextDueAt(nowMs: Long): Long {
        if (!enabled) {
            return (-(1)).toLong()
        }
        if (!(autoUpdate)) {
            return (-(1)).toLong()
        }
        if ((lastUpdatedAt <= (0).toLong())) {
            return Math.max(nowMs, Math.max(nextRetryAtMs, nextRetryAt))
        }
        var hours: Long = effectiveIntervalHours()
        return Math.max(lastUpdatedAt + (hours * 3600000L),
            Math.max(nextRetryAtMs, nextRetryAt))
    }
    // ------------------------------------------------------------ user edit
    /** Request headers for fetching: default/custom UA plus user
         *  headers. CRLF/header-injection and hop-by-hop headers are
         *  refused, never sent. Pure/JVM-tested; the fetcher applies
         *  exactly this map. */
    open fun requestHeaders(): LinkedHashMap<String?, String?>? {
        var `out`: LinkedHashMap<String?, String?>? = LinkedHashMap<String?, String?>()
        var ua: String = (if ((userAgent == null)) "" else (userAgent)!!.trim { it <= ' ' })
        (`out`)!!.put("User-Agent", (if ((isSafeHeaderValue(ua) && !((ua)!!.isEmpty()))) cap(ua, 256) else DEFAULT_USER_AGENT))
        (`out`)!!.put("Accept", "text/plain, */*")
        if ((customHeaders != null)) {
            __loop3@ for (e in ((customHeaders)!!.entries)!!) {
                var k: String = (if (((e)!!.key == null)) "" else ((e)!!.key)!!.trim { it <= ' ' })
                var v: String = (if (((e)!!.value == null)) "" else ((e)!!.value)!!.trim { it <= ' ' })
                if ((!(isSafeHeaderName(k)) || !(isSafeHeaderValue(v)))) {
                    continue@__loop3
                }
                var lk: String? = (k)!!.lowercase(Locale.ROOT)
                if ((((((lk)!!.equals("host") || (lk)!!.equals("content-length")) || (lk)!!.equals("connection")) || (lk)!!.equals("transfer-encoding")) || (lk)!!.equals("accept-encoding"))) {
                    continue@__loop3
                }
                // Never silently truncate a credential header
                // (audit v2.74): overlong is refused, and
                // validateEdit surfaces it to the user.
                if (((v)!!.length > 1024)) {
                    continue@__loop3
                }
                // Case-insensitive dedupe (v2.78): one header
                // per name, custom/later value wins.
                var existing: String? = null
                __loop4@ for (ek in ((`out`)!!.keys)!!) {
                    if ((ek)!!.equals(k, true)) {
                        existing = ek
                    }
                }
                if ((existing != null)) {
                    (`out`)!!.remove(existing)
                }
                (`out`)!!.put(k, v)
            }
        }
        return `out`
    }
    /** Headers safe to forward across a redirect hop: same
         *  origin keeps all; cross-origin keeps only UA/Accept so a
         *  redirecting panel cannot harvest credential headers
         *  (audit v2.50). Pure/JVM-tested. */
    // Control chars (audit v2.74), tab excepted.
    /** Edit validation codes (empty = valid). URL rule: https, or
         *  http only with the user's explicit allowInsecureHttp. */
    open fun validateEdit(): MutableList<String?>? {
        var `out`: MutableList<String?>? = ArrayList<String?>()
        var urlErr: String? = validateUrl(url, allowInsecureHttp)
        if (!((urlErr)!!.isEmpty())) {
            (`out`)!!.add(("url:" + urlErr))
        }
        if (((overridePort < 0) || (overridePort > 65535))) {
            (`out`)!!.add("override-port")
        }
        if ((((overrideAddress != null) && !(((overrideAddress)!!.trim { it <= ' ' })!!.isEmpty())) && !(ManualProfile.validAddress((overrideAddress)!!.trim { it <= ' ' })))) {
            (`out`)!!.add("override-address")
        }
        if (((userIntervalHours == (0).toLong()) || (userIntervalHours > ((24 * 30)).toLong()))) {
            (`out`)!!.add("interval")
        }
        if (((userAgent != null) && !(isSafeHeaderValue(userAgent)))) {
            (`out`)!!.add("user-agent")
        }
        // Every subscriptionFieldOverCap field is checked
        // BEFORE mutate, with its own error code (audit
        // v3.04 third pass): an over-cap edit used to pass
        // validation, mutate, then fail the save silently
        // truncating on decode.
        fun overCap(v: String?, max: Int, code: String) {
            if (v != null && v.length > max) (`out`)!!.add(code)
        }
        overCap(url, MAX_URL_CHARS, "url-too-long")
        overCap(title, 120, "title")
        overCap(userTitle, 120, "user-title")
        overCap(announce, 500, "announce")
        overCap(supportUrl, 500, "support-url")
        overCap(webPageUrl, 500, "web-page-url")
        overCap(quotaPeriod, 64, "quota-period")
        overCap(userAgent, 256, "user-agent")
        overCap(filterInclude, 512, "filter-include")
        overCap(filterExclude, 512, "filter-exclude")
        overCap(filterRegexInclude, 512, "filter-regex-include")
        overCap(filterRegexExclude, 512, "filter-regex-exclude")
        for ((rx, code) in listOf(
                filterRegexInclude to "filter-regex-include",
                filterRegexExclude to "filter-regex-exclude")) {
            var t: String = (rx ?: "").trim { it <= ' ' }
            if (t.isNotEmpty()) {
                try { java.util.regex.Pattern.compile(t) }
                catch (e: Exception) { (`out`)!!.add(code) }
            }
        }
        overCap(overrideAddress, 256, "override-address")
        overCap(fetchProxyId, 128, "fetch-proxy-id")
        overCap(exitProxyId, 128, "exit-proxy-id")
        if ((customHeaders != null)) {
            if (((customHeaders)!!.size > 32)) {
                (`out`)!!.add("header")
            }
            __loop5@ for (e in ((customHeaders)!!.entries)!!) {
                // Reserved/framing headers are refused at edit
                // time, not silently dropped at fetch.
                var hk5: String = ((e)!!.key ?: "").trim { it <= ' ' }
                    .lowercase(Locale.ROOT)
                if (hk5 in listOf("host", "connection",
                        "content-length", "transfer-encoding", "te",
                        "trailer", "upgrade", "accept-encoding")
                    || hk5.startsWith("proxy-")) {
                    (`out`)!!.add("header")
                    break@__loop5
                }
                if (((!(isSafeHeaderName((if (((e)!!.key == null)) "" else ((e)!!.key)!!.trim { it <= ' ' }))) || !(isSafeHeaderValue((e)!!.value))) || (((e)!!.key != null) && ((e)!!.key)!!.length > 128) || (((e)!!.value != null) && (((e)!!.value)!!.length > 1024)))) {
                    (`out`)!!.add("header")
                    break@__loop5
                }
            }
        }
        return `out`
    }
    /** Apply user filter + address/port override + exit proxy to a
         *  freshly fetched body. Override changes only the dial
         *  address/port; SNI/host params stay original so TLS still
         *  validates for the real name. Returns kept profiles. */
    /** Filter only (v2.81): fetcher applies this BEFORE the
         *  per-sub cap so matches beyond the cap are not lost. */
    /** Regex include/exclude verdict for one haystack. */
    open fun regexFilterKeeps(hay: String?): Boolean {
        var inc: String = (filterRegexInclude ?: "")
            .trim { it <= ' ' }
        var exc: String = (filterRegexExclude ?: "")
            .trim { it <= ' ' }
        try {
            if (inc.isNotEmpty() && !java.util.regex.Pattern
                    .compile(inc).matcher(hay ?: "").find()) {
                return false
            }
            if (exc.isNotEmpty() && java.util.regex.Pattern
                    .compile(exc).matcher(hay ?: "").find()) {
                return false
            }
        } catch (e: Exception) {
            return false
        }
        return true
    }
    open fun filterFresh(fresh: MutableList<Profile?>?): MutableList<Profile?>? {
        var `out`: MutableList<Profile?>? = ArrayList<Profile?>()
        if ((fresh == null)) {
            return `out`
        }
        __loop6@ for (p in (fresh)!!) {
            var hay: String = (((((((((p)!!.name + " ") + (p)!!.protocol) + " ") + (p)!!.address) + ":") + (p)!!.port) + " ") + (p)!!.badge())
            if ((((filterInclude != null) && !(((filterInclude)!!.trim { it <= ' ' })!!.isEmpty())) && !(matchesAny(hay, filterInclude)))) {
                continue@__loop6
            }
            if (matchesAny(hay, filterExclude)) {
                continue@__loop6
            }
            if (!regexFilterKeeps(hay)) {
                continue@__loop6
            }
            (`out`)!!.add(p)
        }
        return `out`
    }
    open fun applyEditToFresh(fresh: MutableList<Profile?>?): MutableList<Profile?>? {
        var `out`: MutableList<Profile?>? = ArrayList<Profile?>()
        if ((fresh == null)) {
            return `out`
        }
        __loop7@ for (p in (filterFresh(fresh))!!) {
            var changed: Boolean = false
            if ((((overrideAddress != null) && !(((overrideAddress)!!.trim { it <= ' ' })!!.isEmpty())) && !(((overrideAddress)!!.trim { it <= ' ' })!!.equals((p)!!.address)))) {
                (p)!!.address = (overrideAddress)!!.trim { it <= ' ' }
                changed = true
            }
            if (((overridePort > 0) && (overridePort != (p)!!.port))) {
                (p)!!.port = overridePort
                changed = true
            }
            if (((((exitProxyId != null) && !(((exitProxyId)!!.trim { it <= ' ' })!!.isEmpty())) && ("aether".equals((p)!!.protocol))) && ((p)!!.paramAny("exit_node", "exitNode"))!!.isEmpty())) {
                ((p)!!.params)!!.put("exit_node", (exitProxyId)!!.trim { it <= ' ' })
                changed = true
            }
            if (changed) {
                (p)!!.rawLink = ""
                (p)!!.rawLink = (p)!!.toLink()
                (p)!!.refreshId()
            }
            (`out`)!!.add(p)
        }
        return `out`
    }
    // ------------------------------------------------------------ merge logic
    class MergeResult {
        @JvmField val profiles: MutableList<Profile?>? = ArrayList<Profile?>()
        @JvmField var added: Int = 0
        @JvmField var removed: Int = 0
        @JvmField var kept: Int = 0
        @JvmField var duplicates: Int = 0
        @JvmField var capped: Int = 0
        /** Fresh body was non-empty but the user filter removed
                 *  everything: owned profiles were kept, not deleted. */
        @JvmField var filterEmptied: Boolean = false
        /** Fresh body shrank severely vs owned count: missing kept. */
        @JvmField var shrinkGuarded: Boolean = false
        @JvmField var selectedId: String? = ""
        /** Ids actually removed by this merge (vc312): caller
         *  clears their allowInsecure consent so it cannot revive. */
        @JvmField val removedIds: MutableList<String?>? = ArrayList<String?>()
        /** Old profile id -> fresh replacement id, for selected/
         *  favorite migration when a subscription version changes
         *  the canonical config identity (rows 13/42). */
        @JvmField val idRemap: MutableMap<String?, String?>? =
            java.util.LinkedHashMap<String?, String?>()
    }
    /** Raw HTTP response (pure, JVM-testable). */
    class RawResponse {
        @JvmField var code: Int = 0
        @JvmField val headers: MutableMap<String?, String?>? = HashMap<String?, String?>()
        @JvmField var body: ByteArray? = ByteArray(0)
    }
    companion object {
        const val MAX_URL_CHARS: Int = 8192
        /** 9999-12-31T23:59:59Z: expiry clamp (audit v3.04). */
        const val MAX_EXPIRE_SEC: Long = 253402300799L
        const val MAX_BACKOFF_MS: Long = 6L * 3600000L
        private @JvmStatic fun readCapped(`in`: InputStream?, deadlineMs: Long): ByteArray? {
            var buf: ByteArrayOutputStream? = ByteArrayOutputStream()
            var chunk: ByteArray? = ByteArray(16384)
            var n: Int = 0
            __loop4@ while (((run { n = (`in`)!!.read(chunk); n }) >= 0)) {
                if ((System.currentTimeMillis() > deadlineMs)) {
                    throw Exception("fetch deadline")
                }
                (buf)!!.write((chunk)!!, 0, n)
                if (((buf)!!.size() > MAX_BODY_BYTES)) {
                    throw Exception("subscription body too large (>2 MiB)")
                }
            }
            return (buf)!!.toByteArray()
        }
        internal @JvmStatic fun readHttpResponse(`in`: InputStream?, deadlineMs: Long): RawResponse? {
            var interim____loop9: Int = 0
            __loop9@ while (true) {
                var resp: RawResponse? = readHttpResponseOnce(`in`, deadlineMs)
                if (!(Health.isInterimStatus((resp)!!.code))) {
                    return resp
                }
                if ((interim____loop9 >= 5)) {
                    throw Exception("too many interim responses")
                }
                interim____loop9++
            }
        }
        private @JvmStatic fun readHttpResponseOnce(`in`: InputStream?, deadlineMs: Long): RawResponse? {
            var head: ByteArrayOutputStream? = ByteArrayOutputStream()
            var b: Int = 0
            // LF-only and mixed line endings too (audit v3.04
            // third pass): some panels/proxies answer with
            // bare \n; requiring CRLFCRLF hung until deadline.
            var prev1: Int = -1
            var prev2: Int = -1
            var prev3: Int = -1
            __loop10@ while (((run { b = (`in`)!!.read(); b }) >= 0)) {
                (head)!!.write(b)
                if (((head)!!.size() > 65536)) {
                    throw Exception("headers too large")
                }
                if ((System.currentTimeMillis() > deadlineMs)) {
                    throw Exception("fetch deadline")
                }
                // End of headers: LF LF or LF CR LF (the
                // latter also covers CRLF CRLF).
                if ((b == 10) && ((prev1 == 10)
                        || ((prev1 == 13) && (prev2 == 10)))) {
                    break@__loop10
                }
                prev3 = prev2
                prev2 = prev1
                prev1 = b
            }
            var lines: Array<String?>? = java.util.regex.Pattern.compile("\r\n|\n").split(((head)!!.toString("UTF-8"))!!)
            if ((((lines)!!.size == 0) || !(((lines)!![0])!!.startsWith("HTTP/")))) {
                throw Exception("bad HTTP response")
            }
            var resp: RawResponse? = RawResponse()
            var status: Array<String?>? = java.util.regex.Pattern.compile(" ").split(((lines)!![0])!!, 3)
            (resp)!!.code = (if (((status)!!.size > 1)) java.lang.Integer.parseInt((status)!![1]) else 0)
            var i____loop11: Int = 1
            __loop11@ while ((i____loop11 < (lines)!!.size)) {
                var colon: Int = ((lines)!![i____loop11])!!.indexOf(':')
                if ((colon > 0)) {
                    var k: String = ((((lines)!![i____loop11])!!.substring(0, colon))!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
                    var v: String = (((lines)!![i____loop11])!!.substring((colon + 1)))!!.trim { it <= ' ' }
                    if ((k)!!.equals("content-length")) {
                        var cl: Long = 0L
                        try {
                            cl = java.lang.Long.parseLong(v)
                        } catch (e: NumberFormatException) {
                            throw Exception("bad content-length")
                        }
                        var prev: String? = ((resp)!!.headers)!!.`get`(k)
                        if (((cl < (0).toLong()) || ((prev != null) && (java.lang.Long.parseLong(prev) != cl)))) {
                            throw Exception("bad content-length")
                        }
                    }
                    // vc312: duplicate headers merge (content-
                    // encoding/set-cookie combine in order);
                    // conflicting framing/redirect singletons throw.
                    ((resp)!!.headers)!!.put(k, mergeDupHeader309(k, ((resp)!!.headers)!!.`get`(k), v))
                }
                i____loop11++
            }
            if ((((resp)!!.code < 200) || ((resp)!!.code >= 300))) {
                return resp
            }
            // 204/205 carry no body by definition (audit
            // v3.04 third pass): a stray Content-Length must
            // not make us wait for bytes that never come.
            if ((resp)!!.code == 204 || (resp)!!.code == 205) {
                (resp)!!.body = ByteArray(0)
                return resp
            }
            var te: String = (((resp)!!.headers)!!.getOrDefault("transfer-encoding", ""))!!.trim { it <= ' ' }.lowercase(java.util.Locale.ROOT)
            if (!((te)!!.isEmpty()) && !((te)!!.equals("chunked"))) {
                throw Exception("unsupported transfer-encoding: " + te)
            }
            if ((te)!!.equals("chunked")) {
                (resp)!!.body = readChunked(`in`, deadlineMs)
            } else if (((resp)!!.headers)!!.containsKey("content-length")) {
                var len: Long = java.lang.Long.parseLong(((resp)!!.headers)!!.`get`("content-length"))
                if (((len < (0).toLong()) || (len > (MAX_BODY_BYTES).toLong()))) {
                    throw Exception("subscription body too large (>2 MiB)")
                }
                var buf: ByteArrayOutputStream? = ByteArrayOutputStream()
                var chunk: ByteArray? = ByteArray(16384)
                var left: Long = len
                __loop12@ while ((left > (0).toLong())) {
                    var n: Int = (`in`)!!.read(chunk, 0, (Math.min(((chunk)!!.size).toLong(), left)).toInt())
                    if ((n < 0)) {
                        throw Exception("subscription body truncated")
                    }
                    if ((System.currentTimeMillis() > deadlineMs)) {
                        throw Exception("fetch deadline")
                    }
                    (buf)!!.write((chunk)!!, 0, n)
                    left = (left - (n).toLong())
                }
                (resp)!!.body = (buf)!!.toByteArray()
            } else {
                (resp)!!.body = readCapped(`in`, deadlineMs)
            }
            return resp
        }
        internal @JvmStatic fun readChunked(`in`: InputStream?, deadlineMs: Long): ByteArray? {
            try {
                return Health.readChunkedBody(`in`, deadlineMs, MAX_BODY_BYTES)
            } catch (e: Exception) {
                if ("body too large".equals((e)!!.message)) {
                    throw Exception("subscription body too large (>2 MiB)")
                }
                throw (e)!!
            }
        }
        @JvmStatic fun clampExpireSec(v: Long): Long {
            // batch11-6: millisecond expire headers normalize
            // to seconds instead of clamping to year 2100.
            var sec: Long = if (v > 100000000000L) v / 1000L else v
            return if (sec <= 0L) sec else Math.min(sec, MAX_EXPIRE_SEC)
        }
        /** Exponential refresh backoff: 5m,10m,20m,... 6h cap
         *  (row 14: floor matches the short error retry so
         *  refreshDue/scheduleAll cannot shorten it). The
         *  fetcher's alarm streak (SubscriptionFetcher
         *  .backoffMs, 5m/15m/1h/6h) and recordFailure309
         *  (15m floor) are separate, coarser schedules kept
         *  from the later tree — do not conflate them. */
        @JvmStatic fun backoffMs(failCount: Int): Long {
            if (failCount <= 0) return 0L
            val shift = Math.min(failCount - 1, 20)
            return Math.min(300000L shl shift, MAX_BACKOFF_MS)
        }
        /** Exact content-encoding handling (ali pc F4): layered
             *  encodings decoded in reverse order; gzip/deflate/
             *  identity supported, anything else is an explicit
             *  error, never a silently empty/garbled body. */
        internal @JvmStatic fun decodeContentEncoding(body: ByteArray?, enc: String?): ByteArray? {
            var out: ByteArray? = body
            if (((enc == null) || ((enc)!!.trim { it <= ' ' })!!.isEmpty())) {
                return out
            }
            var parts: MutableList<String?>? = ArrayList<String?>()
            for (part in (enc)!!.split(",")) {
                var v: String = ((part)!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
                if (!((v)!!.isEmpty())) {
                    (parts)!!.add(v)
                }
            }
            if ((parts)!!.size > 3) throw Exception("too many content-encoding layers")
            var i: Int = ((parts)!!.size - 1)
            while ((i >= 0)) {
                var v: String? = (parts)!!.get(i)
                if ((v)!!.equals("identity")) {
                    i--
                    continue
                }
                // gzip: ALL members of a multi-member body
                // (audit v3.04 third pass: GZIPInputStream
                // stopped after the first member and silently
                // dropped the rest of the subscription).
                // deflate: zlib-wrapped AND raw (many panels
                // send raw despite the RFC saying zlib).
                out = when {
                    (v)!!.equals("gzip") || (v)!!.equals("x-gzip") ->
                        decodeGzipMembers(out ?: ByteArray(0))
                    (v)!!.equals("deflate") ->
                        decodeDeflate(out ?: ByteArray(0))
                    else -> throw Exception(
                        "unsupported content-encoding: " + v)
                }
                i--
            }
            return out
        }
        private @JvmStatic fun inflateCapped(
                input: java.io.InputStream): ByteArray {
            val bos = java.io.ByteArrayOutputStream()
            val buf = ByteArray(8192)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                bos.write(buf, 0, n)
                if (bos.size() > MAX_BODY_BYTES) {
                    throw Exception("subscription body too large")
                }
            }
            return bos.toByteArray()
        }
        private @JvmStatic fun decodeDeflate(
                body: ByteArray): ByteArray {
            // qa vc31200: empty deflate is an explicit error,
            // not a silent empty body.
            if (body.isEmpty()) throw Exception("empty deflate body")
            try {
                return inflateCapped(java.util.zip.InflaterInputStream(
                    java.io.ByteArrayInputStream(body)))
            } catch (zlibFail: Exception) {
                // Raw deflate fallback; if that fails too the
                // original zlib error is the honest report.
                try {
                    return inflateCapped(
                        java.util.zip.InflaterInputStream(
                            java.io.ByteArrayInputStream(body),
                            java.util.zip.Inflater(true)))
                } catch (rawFail: Exception) {
                    throw zlibFail
                }
            }
        }
        private @JvmStatic fun decodeGzipMembers(
                body: ByteArray): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            var offset = 0
            var members = 0
            while (offset < body.size) {
                // Skip zero padding between/after members.
                if (body[offset].toInt() == 0) { offset++; continue }
                if (body.size - offset < 18
                    || (body[offset].toInt() and 0xFF) != 0x1F
                    || (body[offset + 1].toInt() and 0xFF) != 0x8B
                    || body[offset + 2].toInt() != 8) {
                    throw Exception("bad gzip member")
                }
                val flg = body[offset + 3].toInt() and 0xFF
                if (flg and 0xE0 != 0) {
                    throw Exception("bad gzip member")
                }
                var p = offset + 10
                if (flg and 0x04 != 0) { // FEXTRA
                    if (p + 2 > body.size) throw Exception("bad gzip member")
                    val xlen = ((body[p].toInt() and 0xFF)
                        or ((body[p + 1].toInt() and 0xFF) shl 8))
                    p += 2 + xlen
                }
                if (flg and 0x08 != 0) { // FNAME
                    while (p < body.size && body[p].toInt() != 0) p++
                    p++
                }
                if (flg and 0x10 != 0) { // FCOMMENT
                    while (p < body.size && body[p].toInt() != 0) p++
                    p++
                }
                if (flg and 0x02 != 0) { // FHCRC (reaudit 52)
                    if (p + 2 > body.size) {
                        throw Exception("bad gzip member")
                    }
                    val hcrc = java.util.zip.CRC32()
                    hcrc.update(body, offset, p - offset)
                    val storedHcrc = (body[p].toInt() and 0xFF) or
                        ((body[p + 1].toInt() and 0xFF) shl 8)
                    if (storedHcrc !=
                            (hcrc.value and 0xFFFFL).toInt()) {
                        throw Exception("gzip header crc mismatch")
                    }
                    p += 2
                }
                if (p > body.size) throw Exception("bad gzip member")
                val inflater = java.util.zip.Inflater(true)
                inflater.setInput(body, p, body.size - p)
                val memberCrc = java.util.zip.CRC32()
                var memberSize = 0L
                val buf = ByteArray(8192)
                while (!inflater.finished()) {
                    val n = inflater.inflate(buf)
                    if (n == 0) {
                        if (inflater.needsInput()
                            || inflater.needsDictionary()) {
                            throw Exception("truncated gzip member")
                        }
                    } else {
                        memberCrc.update(buf, 0, n)
                        memberSize += n.toLong()
                        out.write(buf, 0, n)
                        if (out.size() > MAX_BODY_BYTES) {
                            throw Exception(
                                "subscription body too large")
                        }
                    }
                }
                val consumed = inflater.totalIn.toInt()
                inflater.end()
                // 8-byte trailer: CRC32 + ISIZE, both verified
                // (reaudit 52): corrupt members were accepted
                // and merged as a complete body.
                val trailer = p + consumed
                if (trailer + 8 > body.size) {
                    throw Exception("truncated gzip member")
                }
                fun le32(at: Int): Long =
                    (body[at].toInt() and 0xFF).toLong() or
                    ((body[at + 1].toInt() and 0xFF).toLong() shl 8) or
                    ((body[at + 2].toInt() and 0xFF).toLong() shl 16) or
                    ((body[at + 3].toInt() and 0xFF).toLong() shl 24)
                if (le32(trailer) != memberCrc.value
                        || le32(trailer + 4) !=
                            (memberSize and 0xFFFFFFFFL)) {
                    throw Exception("gzip crc/isize mismatch")
                }
                offset = trailer + 8
                members++
            }
            if (members == 0) throw Exception("bad gzip member")
            return out.toByteArray()
        }
        @JvmStatic fun resolveForAdd(existing: MutableList<Subscription?>?, url: String?): Subscription? {
            var u: String = (if ((url == null)) "" else (url)!!.trim { it <= ' ' })
            var ids: MutableSet<String?>? = java.util.HashSet<String?>()
            if ((existing != null)) {
                __loop8@ for (e in (existing)!!) {
                    if ((e == null)) {
                        continue@__loop8
                    }
                    if (normalizeUrlForDuplicate(u)
                            == normalizeUrlForDuplicate((e)!!.url)) {
                        return e
                    }
                    if (((e)!!.id != null)) {
                        (ids)!!.add((e)!!.id)
                    }
                }
            }
            var sub: Subscription? = Subscription(u)
            var n: Int = 2
            __loop9@ while ((ids)!!.contains(((sub)!!.id)!!)) {
                (sub)!!.id = idForUrl(((u + "#") + n))
                n++
            }
            return sub
        }
        @JvmStatic fun idForUrl(url: String?): String? {
            return ("s" + (Profile.sha256Hex((if ((url == null)) "" else (url)!!.trim { it <= ' ' })))!!.substring(0, 16))
        }
        private @JvmStatic fun cap(v: String?, max: Int): String? {
            if (v == null) return ""
            if ((v)!!.length <= max) return v
            var end: Int = max
            // Never split a surrogate pair (batch11-9).
            if (end > 0 && Character.isHighSurrogate((v)!![end - 1])) {
                end--
            }
            return (v)!!.substring(0, end)
        }
        internal @JvmStatic fun decodeHeaderText(v: String?): String? {
            var s: String = (v)!!.trim { it <= ' ' }
            if (((s)!!.lowercase(Locale.ROOT))!!.startsWith("base64:")) {
                var decoded: String? = Profile.b64DecodeToString(((s)!!.substring(7))!!.trim { it <= ' ' })
                return (if ((decoded == null)) s else (decoded)!!.trim { it <= ' ' })
            }
            return s
        }
        private @JvmStatic fun firstOf(h: MutableMap<String?, String?>?, vararg keys: String?): String? {
            __loop10@ for (k in (keys)!!) {
                if (((h)!!.`get`(k) != null)) {
                    return (h)!!.`get`(k)
                }
            }
            return null
        }
        internal @JvmStatic fun parseLong(s: String?): Long {
            val t = (s ?: "").trim { it <= ' ' }
            try {
                return java.lang.Long.parseLong(t)
            } catch (e: Exception) {
                // Huge all-digit panel value saturates instead
                // of reading as malformed (expiry then clamps).
                val digits = t.removePrefix("+")
                if (digits.isNotEmpty()
                    && digits.all { it.isDigit() }) {
                    return Long.MAX_VALUE
                }
                // Decimal panel values (batch11-6) truncate
                // toward zero instead of keeping stale data;
                // NaN/Infinity stay invalid.
                try {
                    var d: Double = java.lang.Double.parseDouble(
                        (s)!!.trim { it <= ' ' })
                    if (d.isNaN() || d.isInfinite() || d < 0) {
                        return (-(1)).toLong()
                    }
                    return d.toLong()
                } catch (e2: Exception) {
                    return (-(1)).toLong()
                }
            }
        }
        const val DEFAULT_USER_AGENT: String = "IcyNG/2.88"
        /** Chain-local redirect cookie jar (F11): same-host only,
         *  Secure=https only, path-scoped, discarded after fetch.
         *  Never sent cross-origin. Pure/JVM-tested. */
        class CookieJar309 {
            data class C(val name:String,val value:String,val host:String,val path:String,val secure:Boolean,val expiresMs:Long,val httpsOnly:Boolean=false)
            val cookies = ArrayList<C>()
            fun absorb(setCookie: String?, url: String?, nowMs: Long) {
                if (setCookie.isNullOrEmpty() || url == null) return
                var uri = try { java.net.URI(url) } catch (e: Exception) { return }
                var host = uri.host?.lowercase(Locale.ROOT) ?: return
                var setScheme = uri.scheme?.lowercase(Locale.ROOT) ?: return
                for (line in setCookie.split("\n")) {
                    var parts = line.split(";").map { it.trim() }.filter { it.isNotEmpty() }
                    if (parts.isEmpty()) continue
                    var eq = parts[0].indexOf('='); if (eq <= 0) continue
                    var name = parts[0].substring(0, eq).trim(); var value = parts[0].substring(eq + 1).trim()
                    if (!isSafeHeaderName(name) || value.length > 4096 || value.any { it.code < 32 || it.code == 127 }) continue
                    var path = "/"; var secure = false; var expires = Long.MAX_VALUE; var domainOk = true; var domainSeen = false
                    for (attr in parts.drop(1)) {
                        var kv = attr.split("=", limit = 2); var k = kv[0].trim().lowercase(Locale.ROOT)
                        var v = if (kv.size > 1) kv[1].trim() else ""
                        when (k) {
                            "path" -> if (v.startsWith("/")) path = v
                            "secure" -> secure = true
                            // qa vc31200: clamp so a huge Max-Age
                            // cannot overflow into the past/future.
                            "max-age" -> { var s = v.toLongOrNull(); if (s != null) expires = if (s <= 0) nowMs else nowMs + minOf(s, 31536000L) * 1000 }
                            "domain" -> { domainSeen = true; var d = v.lowercase(Locale.ROOT).removePrefix("."); if (d != host) domainOk = false }
                        }
                    }
                    if (!domainOk) continue
                    // qa vc31200: a Secure cookie must not be
                    // planted from plaintext http (session fixation
                    // on the later https hop); __Secure-/__Host-
                    // prefixes enforce their RFC 6265bis rules.
                    var loopback = host == "localhost" || host == "127.0.0.1" || host == "::1"
                    if (secure && setScheme != "https" && !loopback) continue
                    var lname = name.lowercase(Locale.ROOT)
                    if (lname.startsWith("__secure-") && !(secure && setScheme == "https")) continue
                    if (lname.startsWith("__host-") && !(secure && setScheme == "https" && path == "/" && !domainSeen)) continue
                    // Plaintext http must not delete/replace an
                    // https-set cookie of the same name/path.
                    if (setScheme != "https" && cookies.any { it.name == name && it.host == host && it.path == path && (it.secure || it.httpsOnly) }) continue
                    cookies.removeAll { it.name == name && it.host == host && it.path == path }
                    if (value.isNotEmpty() && expires > nowMs) {
                        // Cap jar size; oldest evicted first.
                        while (cookies.size >= 64) cookies.removeAt(0)
                        // Cookies set over https are never sent
                        // back over plaintext http (downgrade leak).
                        cookies.add(C(name, value, host, path, secure, expires, setScheme == "https"))
                    }
                }
            }
            fun headerFor(url: String?, nowMs: Long): String? {
                if (url == null) return null
                var uri = try { java.net.URI(url) } catch (e: Exception) { return null }
                var host = uri.host?.lowercase(Locale.ROOT) ?: return null
                var scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return null
                var path = uri.path?.ifEmpty { "/" } ?: "/"
                cookies.removeAll { it.expiresMs <= nowMs }
                // qa vc31200: RFC path-match boundary, so a
                // Path=/api cookie is not sent to /apixyz.
                var send = cookies.filter { it.host == host &&
                    (path == it.path || (path.startsWith(it.path) &&
                        (it.path.endsWith("/") || (path.length > it.path.length && path[it.path.length] == '/')))) &&
                    (!it.secure && !it.httpsOnly || scheme == "https") }
                return if (send.isEmpty()) null else send.joinToString("; ") { it.name + "=" + it.value }
            }
        }
        /** Merge duplicate response headers: content-encoding and
         *  set-cookie combine (in order); conflicting singletons
         *  for framing/redirect throw. Returns merged value. */
        @JvmStatic fun mergeDupHeader309(key: String?, prev: String?, v: String?): String? {
            if (prev == null) return v
            var k = (key ?: "").lowercase(Locale.ROOT)
            return when (k) {
                "content-encoding" -> prev + ", " + v
                "set-cookie" -> prev + "\n" + v
                "transfer-encoding", "location", "content-length", "subscription-userinfo" ->
                    if (prev.equals(v, true)) prev else throw Exception("conflicting duplicate header: " + k)
                else -> prev
            }
        }
        @JvmStatic fun headersForHop(headers: MutableMap<String?, String?>?, fromUrl: String?, toUrl: String?): LinkedHashMap<String?, String?>? {
            var `out`: LinkedHashMap<String?, String?>? = LinkedHashMap<String?, String?>()
            var same: Boolean = sameOrigin(fromUrl, toUrl)
            __loop11@ for (e in ((headers)!!.entries)!!) {
                var lk: String? = ((e)!!.key)!!.lowercase(Locale.ROOT)
                if (((same || (lk)!!.equals("user-agent")) || (lk)!!.equals("accept"))) {
                    (`out`)!!.put((e)!!.key, (e)!!.value)
                }
            }
            return `out`
        }
        internal @JvmStatic fun sameOrigin(a: String?, b: String?): Boolean {
            try {
                var x: java.net.URI? = java.net.URI(a)
                var y: java.net.URI? = java.net.URI(b)
                var px: Int = (if (((x)!!.getPort() > 0)) (x)!!.getPort() else (if ("https".equals((x)!!.getScheme(), true)) 443 else 80))
                var py: Int = (if (((y)!!.getPort() > 0)) (y)!!.getPort() else (if ("https".equals((y)!!.getScheme(), true)) 443 else 80))
                return ((((((x)!!.getScheme() != null) && ((x)!!.getScheme())!!.equals((y)!!.getScheme(), true)) && ((x)!!.getHost() != null)) && ((x)!!.getHost())!!.equals((y)!!.getHost(), true)) && (px == py))
            } catch (e: Exception) {
                return false
            }
        }
        internal @JvmStatic fun isSafeHeaderName(k: String?): Boolean {
            return ((k != null) && (k)!!.matches(Regex("[A-Za-z0-9!#\$%&'*+.^_`|~-]{1,64}")))
        }
        internal @JvmStatic fun isSafeHeaderValue(v: String?): Boolean {
            if ((v == null)) {
                return false
            }
            var i____loop12: Int = 0
            __loop12@ while ((i____loop12 < (v)!!.length)) {
                var c: Char = (v)!![i____loop12]
                if (((((c).toInt() < 0x20) && (c != '\t')) || ((c).toInt() == 0x7f))) {
                    return false
                }
                i____loop12++
            }
            return true
        }
        private @JvmStatic fun matchesAny(haystack: String?, csv: String?): Boolean {
            if (((csv == null) || ((csv)!!.trim { it <= ' ' })!!.isEmpty())) {
                return false
            }
            var h: String = (haystack)!!.lowercase(Locale.ROOT)
            __loop13@ for (kw in (java.util.regex.Pattern.compile(",").split((csv)!!))!!) {
                var k: String = ((kw)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                if ((!((k)!!.isEmpty()) && (h)!!.contains((k)!!))) {
                    return true
                }
            }
            return false
        }
        /**
             * Merge a refreshed subscription body into the current profile list.
             * Rules:
             *  - manual profiles (subscriptionId empty / manual flag) always kept;
             *  - profiles of other subscriptions always kept;
             *  - selected profile of this subscription always kept, even if it
             *    vanished from the new body;
             *  - surviving profiles adopt the fresh name/link and every
             *    owned/fresh profile has its ping cleared (refresh rule:
             *    no ping shown until a fresh user test);
             *  - duplicates inside the new body (same canonical id) collapse.
             */
        /** Identity old would have after this subscription's
             *  address/port override and exit-proxy are applied, or ""
             *  when neither changes it. */
        private @JvmStatic fun overrideTwinId(old: Profile?, sub: Subscription?): String? {
            var changed: Boolean = false
            var twin: Profile? = (old)!!.copy()
            if (((((sub)!!.overrideAddress != null) && !((((sub)!!.overrideAddress)!!.trim { it <= ' ' })!!.isEmpty())) && !((((sub)!!.overrideAddress)!!.trim { it <= ' ' })!!.equals((twin)!!.address)))) {
                (twin)!!.address = ((sub)!!.overrideAddress)!!.trim { it <= ' ' }
                changed = true
            }
            if ((((sub)!!.overridePort > 0) && ((sub)!!.overridePort != (twin)!!.port))) {
                (twin)!!.port = (sub)!!.overridePort
                changed = true
            }
            if ((((((sub)!!.exitProxyId != null) && !((((sub)!!.exitProxyId)!!.trim { it <= ' ' })!!.isEmpty())) && ("aether".equals((twin)!!.protocol))) && ((twin)!!.paramAny("exit_node", "exitNode"))!!.isEmpty())) {
                ((twin)!!.params)!!.put("exit_node", ((sub)!!.exitProxyId)!!.trim { it <= ' ' })
                changed = true
            }
            if (!(changed)) {
                return ""
            }
            (twin)!!.refreshId()
            return (twin)!!.id
        }
        /** Remarks identity without version/date decoration
         *  (rows 13/42): "Serverless v3.04" and "Serverless
         *  v3.05" are the same subscription station, while a
         *  standalone station number is kept ("DE 1" != "DE 2"). */
        @JvmStatic fun normalizedRemarks(name: String?): String? {
            var s: String? = ((if ((name == null)) "" else name)!!)
                .lowercase(java.util.Locale.ROOT)
            s = (s)!!.replace(
                Regex("\\b20\\d\\d[-/]\\d\\d[-/]\\d\\d\\b"), " ")
            s = (s)!!.replace(
                Regex("\\bv?\\d+(?:\\.\\d+){1,3}\\b"), " ")
            s = (s)!!.replace(Regex("\\bv\\d+\\b"), " ")
            s = (s)!!.replace(Regex("[^\\p{L}\\p{N}]+"), " ")
            return ((s)!!.replace(Regex("\\s+"), " "))!!.trim { it <= ' ' }
        }
        /** Unique fresh replacement for a selected/manual owned
         *  profile whose canonical id changed with the new
         *  subscription version. Ambiguous remarks or protocol
         *  mismatch never match: the old profile then stays. */
        private @JvmStatic fun remarksReplacement(old: Profile?,
                freshById: MutableMap<String?, Profile?>?,
                ownedRemarksCounts: MutableMap<String?, Int?>?): Profile? {
            var key: String? = normalizedRemarks((old)!!.name)
            if (((key)!!.isEmpty())
                || ((ownedRemarksCounts)!!.get(key) != 1)) {
                return null
            }
            var found: Profile? = null
            var count: Int = 0
            for (cand in ((freshById)!!.values)!!) {
                if ((((cand)!!.protocol)!!.equals((old)!!.protocol, true))
                    && ((normalizedRemarks((cand)!!.name))!!.equals(key))) {
                    found = cand
                    count++
                }
            }
            if ((count != 1) || (found == null)) return null
            (freshById)!!.remove((found)!!.id)
            return found
        }
        /** Reaudit 25: a set fetchProxyId cannot be honoured
         *  by the fetcher (no per-profile engine), so the
         *  fetch must fail closed rather than leak direct. */
        @JvmStatic fun fetchProxyBlocked(
                fetchProxyId: String?): Boolean =
            !fetchProxyId.isNullOrBlank()
        /** Shrink guard (reaudit 26): losing at least half
         *  the owned identities in one refresh is guarded
         *  for small sets too, not only owned >= 8. A single
         *  profile rotating (1 -> 1 new) and losing 1 of 2
         *  stay allowed; losing 2+ and at least half does
         *  not. */
        @JvmStatic fun shrinkGuarded(ownedCount: Int,
                retainedCount: Int): Boolean {
            if (ownedCount <= 0) return false
            val dropped = ownedCount - retainedCount
            if (dropped <= 0) return false
            return dropped >= 2 && dropped * 2 >= ownedCount
        }
        @JvmStatic fun merge(current: MutableList<Profile?>?, sub: Subscription?, fresh: MutableList<Profile?>?, selectedId: String?): Subscription.MergeResult? {
            return merge(current, sub, fresh, selectedId, false)
        }
        /** keepMissing: the fresh body was truncated at the profile cap,
             *  so owned profiles absent from it may still exist upstream;
             *  deleting them would be destructive truncation. Keep them. */
        @JvmStatic fun merge(current: MutableList<Profile?>?, sub: Subscription?, fresh: MutableList<Profile?>?, selectedId: String?, keepMissing: Boolean): Subscription.MergeResult? {
            var fresh = fresh
            var keepMissing = keepMissing
            (Health.PING_EPOCH)!!.incrementAndGet()
            // refresh clears ping
            var freshBeforeFilter: Int = (if ((fresh == null)) 0 else (fresh)!!.size)
            fresh = (sub)!!.applyEditToFresh(fresh)
            // A mistyped include-filter emptying a valid body must
            // not delete every owned profile (audit v2.56): keep
            // them and flag it so the UI can warn honestly.
            var filterEmptied: Boolean = ((freshBeforeFilter > 0) && (fresh)!!.isEmpty())
            if (filterEmptied) {
                keepMissing = true
            }
            // Shrink guard (ali pc P1): a valid-but-partial body
            // (panel glitch/geo/rate-limit/format change) must not
            // delete most owned profiles. Severe drop keeps missing
            // and flags it; gradual legitimate deletion still works.
            var ownedCount: Int = 0
            var ownedUniqueIds: MutableSet<String?>? = HashSet<String?>()
            var ownedIds: MutableSet<String?>? = HashSet<String?>()
            var ownedTwinIds: MutableMap<String?, String?>? = HashMap<String?, String?>()
            var nonOwnedIds: MutableSet<String?>? = HashSet<String?>()
            for (old0 in (current)!!) {
                if ((((sub)!!.id)!!.equals((old0)!!.subscriptionId) || (((old0)!!.subscriptionId)!!.isEmpty() && ((sub)!!.url)!!.equals((old0)!!.subscription)))) {
                    // Owned duplicates must not inflate the
                    // shrink-guard denominator (P0).
                    (ownedUniqueIds)!!.add((old0)!!.id)
                    (ownedIds)!!.add((old0)!!.id)
                    // Address/port/exit override twin: fresh body
                    // carries the overridden identity, so it is
                    // the same owned profile, not a drop+add.
                    var twinId: String? = overrideTwinId(old0, sub)
                    if ((twinId != null) && !(twinId)!!.isEmpty()) {
                        (ownedIds)!!.add(twinId)
                        if (!((ownedTwinIds)!!.containsKey((old0)!!.id))) {
                            (ownedTwinIds)!!.put((old0)!!.id, twinId)
                        }
                    }
                } else {
                    (nonOwnedIds)!!.add((old0)!!.id)
                }
            }
            // qa vc30700 (ag fz P0 reference): count the EFFECTIVE
            // fresh body. Duplicate ids collapse below and fresh
            // ids colliding with manual/other-subscription profiles
            // are dropped below, so the raw list size let a padded
            // partial body bypass the guard and delete most owned.
            var effectiveFreshIds: MutableSet<String?>? = HashSet<String?>()
            for (p in (fresh)!!) {
                if (!((nonOwnedIds)!!.contains((p)!!.id))) {
                    (effectiveFreshIds)!!.add((p)!!.id)
                }
            }
            // Identity shrink guard (qa ali pc): batch size
            // alone let a same-size/growing body swap out most
            // owned profiles (delete 5, pad 5 new) unguarded.
            // Count owned identities actually surviving in the
            // effective fresh body; losing at least half of the
            // owned set in one refresh is guarded regardless of
            // how many new profiles pad the body. Gradual
            // legitimate deletion (e.g. 8 of 10) still works,
            // and explicit user deletion never goes through
            // this merge.
            // qa vc31400: count overlap per owned profile --
            // its own id OR its override twin in the effective
            // fresh body, once per profile, so a body carrying
            // both id and twin for half the owned set cannot
            // pad the surviving count to the full owned size.
            // vc31700-fix2 retainedOwnedIds: identity overlap
            // of effective fresh ids with owned ids (own id or
            // override twin, once per owned profile).
            var retainedOwnedIds: MutableSet<String?>? = HashSet<String?>()
            for (fid317 in (effectiveFreshIds)!!) {
                if ((ownedIds)!!.contains(fid317)) {
                    // counted per owned profile below
                }
            }
            for (oid in (ownedUniqueIds)!!) {
                var twin314: String? = (ownedTwinIds)!!.get(oid)
                if (((effectiveFreshIds)!!.contains(oid))
                    || ((twin314 != null) && (effectiveFreshIds)!!.contains(twin314))) {
                    (retainedOwnedIds)!!.add(oid)
                }
            }
            var survivingOwned: Int = (retainedOwnedIds)!!.size
            ownedCount = (ownedUniqueIds)!!.size
            var droppedOwned: Int = ownedCount - survivingOwned
            var shrinkGuarded304: Boolean = shrinkGuarded(
                ownedCount, survivingOwned)
            if (shrinkGuarded304) {
                keepMissing = true
            }
            var r: Subscription.MergeResult? = Subscription.MergeResult()
            (r)!!.filterEmptied = filterEmptied
            (r)!!.shrinkGuarded = shrinkGuarded304
            (r)!!.selectedId = (if ((selectedId == null)) "" else selectedId)
            var freshById: MutableMap<String?, Profile?>? = LinkedHashMap<String?, Profile?>()
            __loop14@ for (p in (fresh)!!) {
                (p)!!.subscriptionId = (sub)!!.id
                (p)!!.subscription = (sub)!!.url
                (p)!!.manual = false
                // Clear on EVERY fresh profile, including newly added
                // ones: a ping carried in the fetched body/object must
                // never be shown as measured here (audit v2.70).
                (p)!!.pingMs = (-(2)).toLong()
                (p)!!.tcpPingMs = (-(2)).toLong()
                (p)!!.lastPingKind = ""
                if (((freshById)!!.put((p)!!.id, p) != null)) {
                    (r)!!.duplicates++
                }
            }
            // Fresh id colliding with a manual/other-subscription
            // profile must never replace/delete it.
            for (old in (current)!!) {
                var owned0: Boolean = ((sub)!!.id)!!.equals((old)!!.subscriptionId)
                    || (((old)!!.subscriptionId)!!.isEmpty() && ((sub)!!.url)!!.equals((old)!!.subscription))
                if (!owned0 && (freshById)!!.remove((old)!!.id) != null) {
                    (r)!!.duplicates++
                }
            }
            var ownedRemarksCounts: MutableMap<String?, Int?>? =
                java.util.HashMap<String?, Int?>()
            for (old0 in (current)!!) {
                var owned0: Boolean = ((sub)!!.id)!!.equals((old0)!!.subscriptionId)
                    || (((old0)!!.subscriptionId)!!.isEmpty()
                        && ((sub)!!.url)!!.equals((old0)!!.subscription))
                if (owned0) {
                    var k: String? = normalizedRemarks((old0)!!.name)
                    if (!((k)!!.isEmpty())) {
                        (ownedRemarksCounts)!!.put(k,
                            ((ownedRemarksCounts)!!.get(k) ?: 0) + 1)
                    }
                }
            }
            var seen: MutableSet<String?>? = HashSet<String?>()
            var removedIds304: MutableSet<String?>? = HashSet<String?>()
            // Cap priority (audit v3.04 third pass): collect
            // candidates first, then admit selected > manual >
            // rest up to MAX_PROFILES. The old first-come cap
            // could drop the SELECTED profile and silently
            // move selection to profiles[0].
            val cand = ArrayList<Profile?>()
            val candNew = ArrayList<Boolean>()
            fun offer(p: Profile?, isNew: Boolean) {
                cand.add(p); candNew.add(isNew)
            }
            __loop15@ for (old in (current)!!) {
                var owned: Boolean = (((sub)!!.id)!!.equals((old)!!.subscriptionId) || (((old)!!.subscriptionId)!!.isEmpty() && ((sub)!!.url)!!.equals((old)!!.subscription)))
                if (!(owned)) {
                    if ((seen)!!.add((old)!!.id)) {
                        offer(old, false)
                    }
                    continue@__loop15
                }
                var replacement: Profile? = (freshById)!!.remove((old)!!.id)
                if ((replacement == null)) {
                    // Override/exit-proxy changed the fresh identity
                    // (audit v2.76): the pre-override selected/manual
                    // profile used to survive beside its overridden
                    // twin, selected pointing at the stale copy.
                    // Match the twin and move selection to it.
                    var twinId: String? = overrideTwinId(old, sub)
                    if ((!((twinId)!!.isEmpty()) && !((twinId)!!.equals((old)!!.id)))) {
                        replacement = (freshById)!!.remove(twinId)
                    }
                    // Subscription version changed the canonical
                    // identity (rows 13/42): a selected/manual
                    // station migrates to its unique fresh remarks
                    // twin instead of accumulating beside it. With
                    // no unique twin the old profile stays below.
                    if ((replacement == null)
                        && (((old)!!.id)!!.equals((r)!!.selectedId)
                            || (old)!!.manual)) {
                        replacement = remarksReplacement(
                            old, freshById, ownedRemarksCounts)
                    }
                    if ((replacement != null)
                        && !(((replacement)!!.id)!!.equals((old)!!.id))) {
                        ((r)!!.idRemap)!!.put((old)!!.id, (replacement)!!.id)
                        if (((old)!!.id)!!.equals((r)!!.selectedId)) {
                            (r)!!.selectedId = (replacement)!!.id
                        }
                    }
                }
                if ((replacement != null)) {
                    (replacement)!!.manual = (old)!!.manual
                    // A user rename (userName flag, audit v2.40) wins
                    // over the upstream name on every refresh.
                    if ("1".equals((old)!!.`param`("userName"))) {
                        (replacement)!!.name = (old)!!.name
                        ((replacement)!!.params)!!.put("userName", "1")
                    }
                    // Subscription refresh clears ping (owner, same
                    // rule as free configs): no ping shown until a
                    // fresh real test.
                    (replacement)!!.pingMs = (-(2)).toLong()
                    (replacement)!!.tcpPingMs = (-(2)).toLong()
                    (replacement)!!.lastPingKind = ""
                    if ((seen)!!.add((replacement)!!.id)) {
                        offer(replacement, false)
                    }
                } else if (((keepMissing || ((old)!!.id)!!.equals((r)!!.selectedId)) || (old)!!.manual)) {
                    (old)!!.pingMs = (-(2)).toLong()
                    (old)!!.tcpPingMs = (-(2)).toLong()
                    (old)!!.lastPingKind = ""
                    if ((seen)!!.add((old)!!.id)) {
                        offer(old, false)
                    }
                } else {
                    // Count unique identities removed, not
                    // duplicate rows (P0 owned-duplicates).
                    if (!(effectiveFreshIds)!!.contains((old)!!.id)
                        && (removedIds304)!!.add((old)!!.id)) {
                        (r)!!.removed++
                        if ((old)!!.id != null) ((r)!!.removedIds)!!.add((old)!!.id)
                    }
                }
            }
            __loop16@ for (p in ((freshById)!!.values)!!) {
                if (!((seen)!!.add((p)!!.id))) {
                    (r)!!.duplicates++
                    continue@__loop16
                }
                offer(p, true)
            }
            // Admit by priority, disclose capped, keep the
            // original list order among admitted profiles.
            fun priority(p: Profile?): Int = when {
                p != null && (p.id ?: "").isNotEmpty()
                    && p.id.equals((r)!!.selectedId) -> 0
                p != null && p.manual -> 1
                else -> 2
            }
            val order = cand.indices.sortedWith(
                compareBy({ priority(cand[it]) }, { it }))
            val admitted = HashSet<Int>()
            for (idx in order) {
                if (admitted.size >= StoreData.MAX_PROFILES) {
                    (r)!!.capped++
                } else {
                    admitted.add(idx)
                }
            }
            for (idx in cand.indices) {
                if (!admitted.contains(idx)) continue
                ((r)!!.profiles)!!.add(cand[idx])
                if (candNew[idx]) (r)!!.added++ else (r)!!.kept++
            }
            // Selected must still exist; if it somehow vanished, pick first.
            var selAlive: Boolean = false
            __loop17@ for (p in ((r)!!.profiles)!!) {
                if (((p)!!.id)!!.equals((r)!!.selectedId)) {
                    selAlive = true
                }
            }
            if (!(selAlive)) {
                (r)!!.selectedId = (if (((r)!!.profiles)!!.isEmpty()) "" else (((r)!!.profiles)!!.`get`(0))!!.id)
            }
            return r
        }
        /** Add manually imported profiles without duplicating existing ids.
             *  Returns how many were actually added. Existing entries keep flags. */
        /** Set by addManual when the cap cut incoming profiles. */
        /** First incoming profile that was REALLY added
         *  (audit v3.04 third pass): not in beforeIds and
         *  present in afterIds. Import used to select
         *  found[0] even when it was a duplicate/capped and
         *  never added. "" = keep current selection. */
        @JvmStatic fun firstAddedId(
                incoming: MutableList<Profile?>?,
                beforeIds: Set<String?>?,
                afterIds: Set<String?>?): String {
            if (incoming == null) return ""
            for (p in incoming) {
                val id = p?.id ?: continue
                if (id.isEmpty()) continue
                if (beforeIds != null && beforeIds.contains(id))
                    continue
                if (afterIds != null && afterIds.contains(id))
                    return id
            }
            return ""
        }
        @Volatile @JvmField var lastAddManualCapped: Boolean = false
        @JvmStatic fun addManual(current: MutableList<Profile?>?, incoming: MutableList<Profile?>?): Int {
            lastAddManualCapped = false
            var byId: MutableMap<String?, Profile?>? = LinkedHashMap<String?, Profile?>()
            __loop18@ for (p in (current)!!) {
                (byId)!!.put((p)!!.id, p)
            }
            var added: Int = 0
            __loop19@ for (p in (incoming)!!) {
                var existing: Profile? = (byId)!!.`get`((p)!!.id)
                if ((existing != null)) {
                    // Manual paste of a subscription station keeps
                    // it across refresh removal (audit v2.76).
                    (existing)!!.manual = true
                    continue@__loop19
                }
                if (((current)!!.size >= StoreData.MAX_PROFILES)) {
                    lastAddManualCapped = true
                    // Still mark duplicates manual past the cap.
                    continue@__loop19
                }
                if (true) {
                    (p)!!.manual = true
                    if (((p)!!.subscriptionId == null)) {
                        (p)!!.subscriptionId = ""
                    }
                    (current)!!.add(p)
                    (byId)!!.put((p)!!.id, p)
                    // dedupe within one import (v2.77)
                    added++
                }
            }
            return added
        }
        /** Replace an edited profile in place (audit v2.53).
             *  Returns 1 replaced, 0 existing gone (deleted while the
             *  editor was open: never resurrect), -1 the edited identity
             *  already exists as a different profile (duplicate id). */
        @JvmStatic fun replaceEdited(current: MutableList<Profile?>?, existingId: String?, saved: Profile?): Int {
            if ((((current == null) || (saved == null)) || (existingId == null))) {
                return 0
            }
            var at: Int = -(1)
            var i____loop20: Int = 0
            __loop20@ while ((i____loop20 < (current)!!.size)) {
                var pr: Profile? = (current)!!.`get`(i____loop20)
                if (((pr)!!.id)!!.equals(existingId)) {
                    if ((at >= 0)) {
                        return -(1)
                    }
                    // pre-existing duplicate
                    at = i____loop20
                } else if (((pr)!!.id)!!.equals((saved)!!.id)) {
                    return -(1)
                }
                i____loop20++
            }
            if ((at < 0)) {
                return 0
            }
            (current)!!.`set`(at, saved)
            return 1
        }
        /** Dedupe by canonical id, keeping manual > first occurrence. */
        @JvmStatic fun dedupe(`in`: MutableList<Profile?>?): MutableList<Profile?>? {
            var byId: MutableMap<String?, Profile?>? = LinkedHashMap<String?, Profile?>()
            var anon: Int = 0
            __loop21@ for (p in (`in`)!!) {
                // Empty ids are distinct profiles (v2.79), never merged.
                var key: String? = (if ((((p)!!.id == null) || ((p)!!.id)!!.isEmpty())) ("\u0000anon" + (anon++)) else (p)!!.id)
                var old: Profile? = (byId)!!.`get`(key)
                if ((old == null)) {
                    (byId)!!.put(key, p)
                    continue@__loop21
                }
                var scoreNew: Int = (if ((p)!!.manual) 1 else 0)
                var scoreOld: Int = (if ((old)!!.manual) 1 else 0)
                if ((scoreNew > scoreOld)) {
                    (byId)!!.put(key, p)
                }
            }
            return ArrayList<Profile?>((byId)!!.values)
        }
        /** Cleanup candidates: unselected, non-manual profiles whose
             *  subscription no longer exists, plus exact duplicates. Pure preview;
             *  caller confirms before deleting. */
        @JvmStatic fun cleanupCandidates(profiles: MutableList<Profile?>?, subs: MutableList<Subscription?>?, selectedId: String?): MutableList<Profile?>? {
            var subIds: MutableSet<String?>? = HashSet<String?>()
            __loop22@ for (s in (subs)!!) {
                (subIds)!!.add((s)!!.id)
            }
            var seen: MutableSet<String?>? = HashSet<String?>()
            var `out`: MutableList<Profile?>? = ArrayList<Profile?>()
            __loop23@ for (p in (profiles)!!) {
                var dup: Boolean = ((((p)!!.id != null) && !(((p)!!.id)!!.isEmpty())) && !((seen)!!.add((p)!!.id)))
                // empty ids distinct (v2.84)
                var orphan: Boolean = ((!((p)!!.manual) && !(((p)!!.subscriptionId)!!.isEmpty())) && !((subIds)!!.contains(((p)!!.subscriptionId)!!)))
                var selected: Boolean = ((((p)!!.id != null) && !(((p)!!.id)!!.isEmpty())) && ((p)!!.id)!!.equals(selectedId))
                if ((((dup || orphan)) && !(selected))) {
                    (`out`)!!.add(p)
                }
            }
            return `out`
        }
        // ------------------------------------------------------------ fetch caps
        const val MAX_BODY_BYTES: Int = ((2 * 1024) * 1024)
        const val MAX_PROFILES_PER_SUB: Int = 500
        const val MAX_REDIRECTS: Int = 5
        /** ASCII (punycode) host of a URI, IDN included
         *  (item 45): URI.getHost() is null for IDN names. */
        internal @JvmStatic fun asciiHost(u: java.net.URI?): String? {
            if (u == null) return null
            (u)!!.getHost()?.let {
                return try { java.net.IDN.toASCII(it) }
                    catch (e: Exception) { it }
            }
            var auth: String = (u)!!.rawAuthority ?: return null
            var at: Int = auth.lastIndexOf('@')
            if (at >= 0) auth = auth.substring(at + 1)
            if (auth.startsWith("[")) {
                var close: Int = auth.indexOf(']')
                return if (close > 0) auth.substring(1, close) else null
            }
            var colon: Int = auth.lastIndexOf(':')
            var host: String = if (colon >= 0
                && auth.substring(colon + 1).all { it.isDigit() })
                auth.substring(0, colon) else auth
            if (host.isEmpty()) return null
            return try { java.net.IDN.toASCII(host) }
                catch (e: Exception) { null }
        }
        /** Validate a subscription URL before fetching. Returns error code or "". */
        @JvmStatic fun validateUrl(url: String?): String? {
            return validateUrl(url, false)
        }
        /** allowInsecureHttp is the user's explicit per-subscription
             *  opt-in; private/loopback hosts stay refused either way. */
        @JvmStatic fun validateUrl(url: String?, allowInsecureHttp: Boolean): String? {
            if (((url == null) || ((url)!!.trim { it <= ' ' })!!.isEmpty())) {
                return "empty"
            }
            if ((url)!!.trim { it <= ' ' }.length > MAX_URL_CHARS) {
                return "url-too-long"
            }
            try {
                var u: java.net.URI? = java.net.URI((url)!!.trim { it <= ' ' })
                var scheme: String? = (if (((u)!!.getScheme() == null)) "" else ((u)!!.getScheme())!!.lowercase(Locale.ROOT))
                if ((!((scheme)!!.equals("https")) && (!((allowInsecureHttp && (scheme)!!.equals("http")))))) {
                    return "https-required"
                }
                var asciiHost: String? = asciiHost(u)
                if (asciiHost.isNullOrEmpty()) {
                    return "bad-host"
                }
                if ((((u)!!.getPort() == 0) || ((u)!!.getPort() > 65535))) {
                    return "bad-port"
                }
                // Userinfo is supported (item 45): the fetcher
                // turns it into an Authorization header and
                // strips it from the request URL, never drops it
                // silently and never sends it cross-origin.
                // A subscription (incl. one arriving via imported
                // backup, auto-fetched on schedule) must not reach
                // LAN/loopback services (SSRF, audit v2.29). Literal
                // private hosts in every spelling are refused here;
                // DNS rebinding via public names is refused at fetch
                // time by resolving once, checking every answer with
                // resolvedAddressesAllowed, and dialing that pinned
                // address (SubscriptionFetcher).
                if (privateLiteralHost(asciiHost)) {
                    return "private-host"
                }
                return ""
            } catch (e: Exception) {
                return "bad-url"
            }
        }
        /** Private/loopback literal host: dotted, mapped, integer
             *  (2130706433 = 127.0.0.1) and localhost spellings. */
        internal @JvmStatic fun privateLiteralHost(host: String?): Boolean {
            return Routing.privateLiteralHost(host)
        }
        /** True only for a globally routable unicast address:
             *  private/loopback/link-local/CGNAT (Routing.isPrivateIp)
             *  plus multicast, documentation, benchmarking and reserved
             *  ranges a rebinding answer must never dial. */
        @JvmStatic fun isPublicResolvedAddress(ip: String?): Boolean {
            if (((ip == null) || ((ip)!!.trim { it <= ' ' })!!.isEmpty())) {
                return false
            }
            var v: String = (java.util.regex.Pattern.compile("%").split((((ip)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))!!))!![0]
            if (Routing.isPrivateIp(v)) {
                return false
            }
            var v4: Long = Routing.ipv4ToLong(v)
            if ((v4 >= (0).toLong())) {
                return ((((((!(Routing.cidrMatches("192.0.0.0/24", v)) && !(Routing.cidrMatches("192.0.2.0/24", v))) && !(Routing.cidrMatches("198.51.100.0/24", v))) && !(Routing.cidrMatches("203.0.113.0/24", v))) && !(Routing.cidrMatches("198.18.0.0/15", v))) && !(Routing.cidrMatches("224.0.0.0/4", v))) && !(Routing.cidrMatches("240.0.0.0/4", v)))
            }
            var g: IntArray? = Routing.expandIpv6(v)
            if ((g == null)) {
                return false
            }
            if (((((g)!![0] and 0xff00)) == 0xff00)) {
                return false
            }
            // multicast
            if ((((g)!![0] == 0x2001) && ((g)!![1] == 0x0db8))) {
                return false
            }
            // doc
            if ((((((g)!![0] == 0x0100) && ((g)!![1] == 0)) && ((g)!![2] == 0)) && ((g)!![3] == 0))) {
                return false
            }
            // 100::/64 discard-only
            // Only global unicast 2000::/3 may be dialed
            // (qa v3.04); unallocated/reserved space and
            // special registries inside 2000::/3
            // (2001:2::/48 benchmarking, 2001:20::/28
            // ORCHIDv2, 3fff::/20 documentation) are not
            // public endpoints.
            if ((((g)!![0] and 0xe000)) != 0x2000) {
                return false
            }
            if (((g)!![0] == 0x2001) && (((g)!![1] == 0x0002) || (((g)!![1] and 0xfff0) == 0x0020))) {
                return false
            }
            if (((g)!![0] == 0x3fff) && (((g)!![1] and 0xf000) == 0)) {
                return false
            }
            return true
        }
        /** DNS-rebinding gate: EVERY resolved address must be
             *  public. One private answer among public ones refuses the
             *  fetch, because the dialer could pick that answer. */
        @JvmStatic fun resolvedAddressesAllowed(ips: MutableList<String?>?): Boolean {
            if (((ips == null) || (ips)!!.isEmpty())) {
                return false
            }
            __loop24@ for (ip in (ips)!!) {
                if (!(isPublicResolvedAddress(ip))) {
                    return false
                }
            }
            return true
        }
        /** Cap a parsed profile list; returns truncated copy. */
        @JvmStatic fun capProfiles(`in`: MutableList<Profile?>?): MutableList<Profile?>? {
            if (((`in`)!!.size <= MAX_PROFILES_PER_SUB)) {
                return `in`
            }
            return ArrayList<Profile?>((`in`)!!.subList(0, MAX_PROFILES_PER_SUB))
        }
        internal @JvmStatic fun b64(s: String?): String? {
            return B64.encode((s)!!.toByteArray(StandardCharsets.UTF_8))
        }
        /**
         * Recognize a lone subscription link arriving through QR/text
         * import. Returns the URL, or "" when the input should go
         * through ordinary profile parsing instead.
         *
         * Only a single HTTPS URL qualifies, and it must pass the
         * same validation as a manually entered subscription (public
         * host, no userinfo). An explicit-port URL with no path or
         * query is left alone: that shape is an HTTPS proxy profile,
         * not a subscription endpoint. A path/query makes the
         * subscription intent explicit even with a port.
         */
        @JvmStatic fun importSubscriptionUrl(text: String?): String {
            if (text == null) return ""
            var t = text.replace("\uFEFF", "").trim()
            if (t.length >= 2 &&
                ((t.first() == '"' && t.last() == '"') ||
                    (t.first() == '\'' && t.last() == '\''))) {
                t = t.substring(1, t.length - 1).trim()
            }
            if (t.isEmpty() || t.any { it.isWhitespace() }) return ""
            // PattNG install schemes (also icyng spelling):
            // v2rayng://install-sub?url=<https> and
            // install-config; the inner URL must pass the
            // same subscription validation below. The OS
            // deeplink registration (manifest) is separate;
            // pasted/shared links land here.
            var lowerT: String = t.lowercase(Locale.ROOT)
            for (prefix in listOf("v2rayng://install-sub?",
                    "v2rayng://install-config?",
                    "icyng://install-sub?",
                    "icyng://install-config?",
                    "icyng://install?")) {
                if (lowerT.startsWith(prefix)) {
                    var query: String = t.substring(prefix.length)
                    var inner: String? = null
                    for (pair in query.split("&")) {
                        var eq: Int = pair.indexOf('=')
                        if (eq > 0 && "url".equals(
                                pair.substring(0, eq), true)) {
                            inner = Profile.pctDecode(
                                pair.substring(eq + 1))
                        }
                    }
                    if (inner.isNullOrEmpty()) return ""
                    return importSubscriptionUrl(inner)
                }
            }
            if (!t.lowercase(Locale.ROOT).startsWith("https://")) return ""
            if (!validateUrl(t).isNullOrEmpty()) return ""
            // A credential-bearing link is not auto-recognized
            // from QR/text; it stays an explicit manual entry.
            try {
                if (java.net.URI(t).rawUserInfo != null) return ""
            } catch (e: Exception) { return "" }
            return try {
                val uri = java.net.URI(t)
                val path = uri.rawPath ?: ""
                val query = uri.rawQuery ?: ""
                if (uri.port > 0 && (path.isEmpty() || path == "/") &&
                    query.isEmpty()) {
                    ""
                } else {
                    t
                }
            } catch (e: Exception) {
                ""
            }
        }
        /**
         * Selection after a confirmed import: an existing selection
         * (persisted or the never-selected fallback already on screen)
         * always wins. Only a truly empty selection falls back to the
         * first available profile, matching the existing
         * never-selected rule without persisting a new choice.
         */
        @JvmStatic fun selectedIdAfterImport(
            currentId: String?,
            firstAvailableId: String?
        ): String {
            val current = currentId?.trim().orEmpty()
            if (current.isNotEmpty()) return current
            return firstAvailableId?.trim().orEmpty()
        }
        /** Duplicate-detection URL normal form (ag fz): scheme/
         *  host case, default port and trailing slash do not
         *  make a new subscription; query still distinguishes;
         *  IDN host punycoded. Unparseable input returns trimmed
         *  original so distinct strings never collapse. */
        @JvmStatic fun normalizeUrlForDuplicate(url: String?): String {
            val raw = (url ?: "").trim()
            return try {
                val u = java.net.URI(raw)
                val scheme = (u.scheme ?: "").lowercase(java.util.Locale.ROOT)
                var host = (asciiHost(u) ?: return raw)
                    .lowercase(java.util.Locale.ROOT)
                val port = when {
                    u.port < 0 -> -1
                    scheme == "https" && u.port == 443 -> -1
                    scheme == "http" && u.port == 80 -> -1
                    else -> u.port
                }
                var path = u.rawPath ?: ""
                if (path.length > 1) path = path.trimEnd('/')
                if (path == "/") path = ""
                val sb = StringBuilder()
                sb.append(scheme).append("://")
                if (u.rawUserInfo != null) sb.append(u.rawUserInfo).append('@')
                sb.append(host)
                if (port >= 0) sb.append(':').append(port)
                sb.append(path)
                if (u.rawQuery != null) sb.append('?').append(u.rawQuery)
                sb.toString()
            } catch (e: Exception) { raw }
        }
        /** Charset from Content-Type (ag fz): unknown/absent
         *  falls back to UTF-8, never throws. */
        @JvmStatic fun charsetFromContentType(
                contentType: String?): java.nio.charset.Charset {
            val m = Regex("(?i)charset\\s*=\\s*\"?([^\";\\s]+)")
                .find(contentType ?: "") ?: return Charsets.UTF_8
            return try {
                java.nio.charset.Charset.forName(m.groupValues[1])
            } catch (e: Exception) { Charsets.UTF_8 }
        }

        /** Host-only preview of an import subscription URL:
         *  token/path never shown (ag fz). */
        @JvmStatic fun importSubscriptionHost(text: String?): String {
            val url = importSubscriptionUrl(text)
            if (url.isEmpty()) return ""
            return try { java.net.URI(url).host ?: "" }
            catch (e: Exception) { "" }
        }

    }
}
