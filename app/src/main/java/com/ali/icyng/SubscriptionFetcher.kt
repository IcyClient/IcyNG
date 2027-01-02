package com.ali.icyng

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.HashMap

/**
 * Hardened subscription fetching (audit fix): status check, redirect cap
 * (http/https only), body size cap, profile count cap, response headers
 * captured, http:// flagged as a warning instead of silently trusted.
 * Auto-refresh: inexact alarms per subscription (no exact-alarm
 * permission needed); stage-2 UI calls scheduleAll after edits and the
 * app refreshes due subscriptions on open. No RECEIVE_BOOT_COMPLETED:
 * alarms are re-armed on every app open instead (minimal permissions
 * for Play Protect / Play review); after a reboot with the app never
 * opened, no background refresh runs until first open.
 */
class SubscriptionFetcher {
    private constructor() {
    }
    open class Result {
        @JvmField var profiles: MutableList<Profile?>? = null
        @JvmField var headers: MutableMap<String?, String?>? = HashMap<String?, String?>()
        @JvmField var truncated: Boolean = false
    }
    // Overall deadline across redirects and body: per-hop
    // timeouts alone let a slow-drip server hold the refresh
    // indefinitely (audit v2.32).
    // Connecting/Reconnecting: no proven SOCKS yet and own
    // package bypasses TUN; direct fetch leaks IP/DNS and
    // the subscription token URL (audit v2.38). Defer.
    // Own package is disallowed from TUN, so a plain fetch
    // leaks the real IP/DNS mid-session. Ride the live
    // session SOCKS when connected (audit v2.33); the dial
    // then happens at the tunnel exit, not on the LAN.
    // Direct fetches resolve once, refuse any non-public
    // answer (DNS rebinding), and dial that pinned address
    // with TLS SNI + hostname verification for the name.
    // No https -> http downgrade on redirect; http is
    // followed only when the user opted in AND the
    // original subscription URL itself was http.
    // Origin stays the INITIAL url (v2.79): credential
    // headers stripped cross-origin never return on a
    // later same-origin hop at the attacker panel.
    // Streaming cap (audit v2.80): readAllBytes
    // allocated the whole expansion before the size
    // check; a small gzip bomb could OOM the app.
    // Filter before cap (v2.81).
    // Domain-form SOCKS with the ephemeral pair (audit
    // v2.49): java.net.Proxy resolved the subscription host
    // locally (DNS leak) and could not authenticate.
    /** Direct fetch with DNS-rebinding defense: resolve the host
         *  once, refuse unless EVERY answer is public, then dial the
         *  pinned address (no second resolution for the dialer to
         *  rebind). TLS uses the original hostname for SNI and
         *  endpoint identification, so pinning does not weaken
         *  certificate verification. */
    // DNS race (audit v2.52): resolution ran before any
    // gate recheck/cancel registration, so connecting
    // mid-resolve leaked the query and the dial. Recheck
    // before and after resolving; never dial once the
    // connecting window has opened.
    // SNIHostName rejects IP literals: omit SNI
    // for them, endpoint identification stays on
    // (audit v2.45).
    // Connecting began mid-fetch: cancelled direct
    // fetch is final, never retry next address.
    // A rebinding refusal or deadline is final; a
    // connect failure may try the next public answer.
    // Skip interim 1xx (v2.56): headers only, final follows.
    // Header block, capped.
    // Duplicate Content-Length must never be
    // last-wins (audit v2.72): a short second value
    // truncated the body and the merge then deleted
    // profiles. Differing/invalid duplicates are a
    // hard error; an identical duplicate is accepted
    // exactly as in Health (audit v2.73 unify).
    // Overflow-safe cap + slow-drip deadline live in
    // Health.readChunkedBody (audit v2.52, JVM-tested).
    /** Fetch + non-destructive merge + persist. Returns merge stats. */
    // HTML error/empty/new format: keep existing profiles,
    // do not mark updated.
    // Atomic merge: a concurrent refresh/UI edit between
    // load and save must not be lost (audit v2.33).
    // Deleted/edited during the slow fetch: never
    // resurrect it or revert edits with the stale object.
    // Filter emptied a valid body (audit v2.74):
    // not a success — record error and do not
    // advance the schedule a full interval.
    // Write pref inside the same lock so a user selection
    // right after merge is not overwritten (audit v2.38).
    /** Refresh every due subscription; failures recorded, never fatal. */
    // Record only lastError on the FRESH copy: upserting
    // the stale pre-fetch object reverted user edits
    // made during the fetch (audit v2.33). Deleted
    // during refresh stays deleted.
    // ------------------------------------------------------------- alarms
    // Overdue (e.g. after a failed refresh): back off instead of
    // busy-looping the alarm.
    // Inexact: no SCHEDULE_EXACT_ALARM permission, battery friendly.
    // On-open refresh still covers due subscriptions.
    /** Cancel the refresh alarm for one subscription. */
    /** Alarm target: refresh due subscriptions in the background. */
    open class SubAlarmReceiver : BroadcastReceiver() {
        override fun onReceive(ctx: Context,  intent: Intent) {
            // Re-arm first: if the process is killed during the long
            // fetch, the next alarm still exists (audit v2.27).
            try {
                scheduleAll(ctx)
            } catch (ignored: Throwable) {
            }
            // JobService, not goAsync (v2.56): see FetchJobService.
            FetchJobService.schedule(ctx, FetchJobService.KIND_SUB)
        }
    }
    companion object {
        @JvmStatic fun fetch(url: String?): SubscriptionFetcher.Result? {
            return fetch(url, null)
        }
        @JvmStatic fun fetch(url: String?, sub: Subscription?): SubscriptionFetcher.Result? {
            // Reaudit 25: fetchProxyId cannot be honoured
            // here; never silently fetch direct/session.
            if (sub != null && Subscription.fetchProxyBlocked(
                    (sub)!!.fetchProxyId)) {
                throw Exception(
                    "fetch-proxy-unsupported: clear the fetch " +
                    "proxy for this subscription")
            }
            var allowHttp: Boolean = ((sub != null) && (sub)!!.allowInsecureHttp)
            var err: String? = Subscription.validateUrl(url, allowHttp)
            if (!((err)!!.isEmpty())) {
                throw IllegalArgumentException(("invalid subscription url: " + err))
            }
            var r: SubscriptionFetcher.Result? = SubscriptionFetcher.Result()
            var deadlineMs: Long = (System.currentTimeMillis() + 90000)
            var current: String = (url)!!.trim { it <= ' ' }
            var origin: String? = current
            var cookieJar309 = Subscription.Companion.CookieJar309()
            var hop____loop1: Int = 0
            __loop1@ while ((hop____loop1 <= Subscription.MAX_REDIRECTS)) {
                if ((IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING)) {
                    throw Exception("fetch deferred while connecting")
                }
                var hopHeaders: MutableMap<String?, String?>? = Subscription.headersForHop(requestHeaders(sub), origin, current)
                // IDN host -> punycode and userinfo -> Basic
                // Authorization for this hop only (item 45);
                // headersForHop already strips credentials
                // cross-origin, and userinfo is re-derived from
                // the current URL itself each hop.
                try {
                    var hopUri = java.net.URI(current)
                    var ui: String? = hopUri.rawUserInfo
                    if (!ui.isNullOrEmpty()
                        && !(hopHeaders)!!.keys.any { it.equals("authorization", true) }) {
                        var decodedUi: String = java.net.URLDecoder.decode(
                            ui.replace("+", "%2B"), "UTF-8")
                        var basic: String = android.util.Base64.encodeToString(
                            decodedUi.toByteArray(StandardCharsets.UTF_8),
                            android.util.Base64.NO_WRAP)
                        (hopHeaders)!!["Authorization"] = "Basic " + basic
                    }
                } catch (ignored: Exception) {
                }
                current = Subscription.normalizeUrlForDuplicate(current)
                try {
                    var ui2: String? = java.net.URI(current).rawUserInfo
                    if (!ui2.isNullOrEmpty()) {
                        current = current.replaceFirst(ui2 + "@", "")
                    }
                } catch (ignored: Exception) {
                }
                // qa vc31200: jar cookies merge with (never
                // silently replace) a user Cookie header.
                cookieJar309.headerFor(current, System.currentTimeMillis())?.let { jarCookie ->
                    var userCookie = (hopHeaders)!!.entries.firstOrNull { it.key.equals("cookie", true) }?.value
                    (hopHeaders)!!.put("Cookie", if (userCookie.isNullOrEmpty()) jarCookie else userCookie + "; " + jarCookie)
                }
                var resp: Subscription.RawResponse? = (if ((IcyVpnService.running && (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED))) fetchViaSocks(current, hopHeaders, deadlineMs) else fetchDirectPinned(current, hopHeaders, deadlineMs))
                cookieJar309.absorb(((resp)!!.headers)!!.`get`("set-cookie"), current, System.currentTimeMillis())
                if ((((resp)!!.code >= 300) && ((resp)!!.code < 400))) {
                    var loc: String? = ((resp)!!.headers)!!.`get`("location")
                    if (((loc == null) || (hop____loop1 == Subscription.MAX_REDIRECTS))) {
                        throw Exception("too many redirects")
                    }
                    var next: URL? = URL(URL(current), loc)
                    var allowNextHttp: Boolean = (allowHttp && ((current)!!.lowercase(java.util.Locale.ROOT))!!.startsWith("http://"))
                    var rerr: String? = Subscription.validateUrl((next)!!.toString(), allowNextHttp)
                    if (!((rerr)!!.isEmpty())) {
                        throw Exception((("redirect refused (" + rerr) + ")"))
                    }
                    current = (next)!!.toString()
                    hop____loop1++
                    continue@__loop1
                }
                if ((((resp)!!.code < 200) || ((resp)!!.code >= 300))) {
                    throw Exception(("HTTP " + (resp)!!.code))
                }
                ((r)!!.headers)!!.putAll(((resp)!!.headers)!!)
                var rawBody: ByteArray? = (resp)!!.body
                var rawBody2: ByteArray? = Subscription.decodeContentEncoding(rawBody, ((resp)!!.headers)!!.`get`("content-encoding"))
                var body: String? = String((rawBody2)!!,
                    Subscription.charsetFromContentType(
                        ((resp)!!.headers)!!.get("content-type")))
                var parsed: Profile.ImportResult? = Profile.parseImportResult(Profile.decodeSubscription(body))
                var found: MutableList<Profile?>? = (parsed)!!.profiles
                if ((sub != null)) {
                    found = (sub)!!.filterFresh(found)
                }
                if (((parsed)!!.truncated || ((found)!!.size > Subscription.MAX_PROFILES_PER_SUB))) {
                    (r)!!.truncated = true
                }
                if ((((parsed)!!.invalid > 0) && ((parsed)!!.invalid >= (found)!!.size))) {
                    (r)!!.truncated = true
                }
                (r)!!.profiles = Subscription.capProfiles(found)
                return r
                hop____loop1++
            }
            throw Exception("too many redirects")
        }
        private @JvmStatic fun requestHeaders(sub: Subscription?): MutableMap<String?, String?>? {
            if ((sub != null)) {
                return (sub)!!.requestHeaders()
            }
            var h: MutableMap<String?, String?>? = java.util.LinkedHashMap<String?, String?>()
            (h)!!.put("User-Agent", Subscription.DEFAULT_USER_AGENT)
            (h)!!.put("Accept", "text/plain, */*")
            return h
        }
        private @JvmStatic fun fetchViaSocks(url: String?, headers: MutableMap<String?, String?>?, deadlineMs: Long): Subscription.RawResponse? {
            var remain: Long = (deadlineMs - System.currentTimeMillis())
            if ((remain <= (0).toLong())) {
                throw Exception("fetch deadline")
            }
            var timeout: Int = (Math.min((30000).toLong(), remain)).toInt()
            var r: Health.SocksHttpResponse? = Health.fetchViaSocks(IcyVpnService.sessionSocksPort, IcyVpnService.sessionLoopbackUser, IcyVpnService.sessionLoopbackPass, url, headers, timeout, Subscription.MAX_BODY_BYTES)
            var resp: Subscription.RawResponse? = Subscription.RawResponse()
            (resp)!!.code = (r)!!.status
            ((resp)!!.headers)!!.putAll(((r)!!.headers)!!)
            if ((((resp)!!.code >= 200) && ((resp)!!.code < 300))
                && (resp)!!.code != 204 && (resp)!!.code != 205) {
                (resp)!!.body = (r)!!.body
            }
            return resp
        }
        private @JvmStatic fun fetchDirectPinned(url: String?, headers: MutableMap<String?, String?>?, deadlineMs: Long): Subscription.RawResponse? {
            var uri: java.net.URI? = java.net.URI(url)
            var host: String? = (uri)!!.getHost()
            var https: Boolean = "https".equals((uri)!!.getScheme(), true)
            var port: Int = (if (((uri)!!.getPort() > 0)) (uri)!!.getPort() else (if (https) 443 else 80))
            if ((IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING)) {
                throw Exception("fetch deferred while connecting")
            }
            var addrs: Array<java.net.InetAddress?>? = java.net.InetAddress.getAllByName(host)
            if (((IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING) || (System.currentTimeMillis() > deadlineMs))) {
                throw Exception("fetch deferred while connecting")
            }
            var publicAddrs: MutableList<java.net.InetAddress?>? = java.util.ArrayList<java.net.InetAddress?>()
            __loop5@ for (a in (addrs)!!) {
                if (Subscription.isPublicResolvedAddress((a)!!.getHostAddress())) {
                    (publicAddrs)!!.add(a)
                }
            }
            if ((publicAddrs)!!.isEmpty()) {
                throw Exception(("subscription host resolves to a " + "non-public address (DNS rebinding refused)"))
            }
            var path: String? = (if ((((uri)!!.getRawPath() == null) || ((uri)!!.getRawPath())!!.isEmpty())) "/" else (uri)!!.getRawPath())
            if (((uri)!!.getRawQuery() != null)) {
                path += ("?" + (uri)!!.getRawQuery())
            }
            var last: Exception? = null
            __loop6@ for (addr in (publicAddrs)!!) {
                var remain: Long = (deadlineMs - System.currentTimeMillis())
                if ((remain <= (0).toLong())) {
                    throw Exception("fetch deadline")
                }
                var socket: java.net.Socket? = java.net.Socket()
                var cancelFetch: Runnable? = Health.registerDirectFetch(object : Runnable { override fun run() { run __lam7@{
                    try {
                        (socket)!!.close()
                    } catch (ignored: Throwable) {
                    }
                } } })
                try {
                    if ((IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING)) {
                        throw Exception("fetch deferred while connecting")
                    }
                    (socket)!!.connect(InetSocketAddress(addr, port), (Math.min((15000).toLong(), remain)).toInt())
                    (socket)!!.setSoTimeout((Math.min((20000).toLong(), Math.max((1).toLong(), (deadlineMs - System.currentTimeMillis())))).toInt())
                    var conn: java.net.Socket? = socket
                    if (https) {
                        var factory: javax.net.ssl.SSLSocketFactory? = ((javax.net.ssl.SSLSocketFactory.getDefault()) as javax.net.ssl.SSLSocketFactory?)
                        var tls: javax.net.ssl.SSLSocket? = (((factory)!!.createSocket(socket, host, port, true)) as javax.net.ssl.SSLSocket?)
                        var params: javax.net.ssl.SSLParameters? = (tls)!!.getSSLParameters()
                        if (!(Routing.isIpLiteral(host))) {
                            (params)!!.setServerNames((java.util.Collections.singletonList(javax.net.ssl.SNIHostName(host))) as MutableList<javax.net.ssl.SNIServerName>)
                        }
                        (params)!!.setEndpointIdentificationAlgorithm("HTTPS")
                        (tls)!!.setSSLParameters(params)
                        (tls)!!.startHandshake()
                        conn = tls
                    }
                    var req: StringBuilder? = StringBuilder()
                    (((req)!!.append("GET "))!!.append(path))!!.append(" HTTP/1.1\r\n")
                    ((req)!!.append("Host: "))!!.append((if ((host)!!.contains(":")) (("[" + host) + "]") else host))
                    if (((uri)!!.getPort() > 0)) {
                        ((req)!!.append(':'))!!.append(port)
                    }
                    (req)!!.append("\r\n")
                    __loop8@ for (e in ((headers)!!.entries)!!) {
                        if (((e)!!.key)!!.equals("host", true)) {
                            continue@__loop8
                        }
                        ((((req)!!.append((e)!!.key))!!.append(": "))!!.append((e)!!.value))!!.append("\r\n")
                    }
                    (req)!!.append("Accept-Encoding: identity\r\n")
                    (req)!!.append("Connection: close\r\n\r\n")
                    ((conn)!!.getOutputStream())!!.write((((req)!!.toString())!!.toByteArray(StandardCharsets.UTF_8))!!)
                    ((conn)!!.getOutputStream())!!.flush()
                    var resp: Subscription.RawResponse? = readHttpResponse((conn)!!.getInputStream(), deadlineMs)
                    try {
                        (conn)!!.close()
                    } catch (ignored: Exception) {
                    }
                    return resp
                } catch (e: Exception) {
                    if ((IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING)) {
                        throw (e)!!
                    }
                    last = e
                    try {
                        (socket)!!.close()
                    } catch (ignored: Exception) {
                    }
                    if ((System.currentTimeMillis() > deadlineMs)) {
                        throw (e)!!
                    }
                } finally {
                    Health.unregisterDirectFetch(cancelFetch)
                }
            }
            throw ((if ((last != null)) last else Exception("fetch failed")))!!
        }
        internal @JvmStatic fun readHttpResponse(`in`: InputStream?, deadlineMs: Long): Subscription.RawResponse? =
            Subscription.readHttpResponse(`in`, deadlineMs)
        private val REFRESHING: MutableSet<String?>? = java.util.concurrent.ConcurrentHashMap.newKeySet()
        private val FAIL_STREAK: MutableMap<String, Int> =
            java.util.concurrent.ConcurrentHashMap()
        @JvmStatic fun refresh(ctx: Context?, sub: Subscription?): Subscription.MergeResult? {
            // Disabled subscription (PattNG enabled flag):
            // explicit refusal, profiles untouched. The
            // stored record wins over a stale caller copy.
            try {
                for (s2 in Store(ctx).loadSubscriptions()!!) {
                    if (((s2)!!.id)!!.equals((sub)!!.id)
                            && !(s2)!!.enabled) {
                        throw Exception("subscription disabled")
                    }
                }
            } catch (e: Exception) {
                if ("subscription disabled".equals(e.message)) {
                    throw e
                }
            }
            if (!((sub)!!.enabled)) {
                throw Exception("subscription disabled")
            }
            if (!((REFRESHING)!!.add((sub)!!.id))) {
                throw Exception("refresh already running")
            }
            // Settings fingerprint (audit v3.04 third pass):
            // if the user edits filter/headers/override/url
            // during the fetch, the result was fetched with
            // stale settings — discard it and retry ONCE with
            // the fresh record; a stale error is never stamped
            // onto the edited record.
            var attemptSub: Subscription? = sub
            var fetchFingerprint: String =
                (attemptSub)!!.settingsFingerprint()
            try {
                var store: Store? = Store(ctx)
                var attempt = 0
                while (true) {
                    fetchFingerprint =
                        (attemptSub)!!.settingsFingerprint()
                    var r: SubscriptionFetcher.Result? =
                        fetch((attemptSub)!!.url, attemptSub)
                    if ((((r)!!.profiles == null)
                        || ((r)!!.profiles)!!.isEmpty())) {
                        throw Exception("empty subscription response")
                    }
                    val mergedBox: Array<Subscription.MergeResult?>? =
                        arrayOfNulls<Subscription.MergeResult>(1)
                    val currentBox: Array<Subscription?>? =
                        arrayOfNulls<Subscription>(1)
                    val mergeError: Array<String?>? =
                        arrayOfNulls<String>(1)
                    val consentCandidateIds309: MutableSet<String?> =
                        java.util.HashSet<String?>()
                    val fp304 = fetchFingerprint
                    var saved: Boolean = (store)!!.updateDataBackground(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam13@{
                        var current: Subscription? = null
                        __loop14@ for (s2 in ((d)!!.subscriptions)!!) {
                            if (((s2)!!.id)!!.equals((attemptSub)!!.id)) {
                                current = s2
                            }
                        }
                        if ((current == null)) {
                            (mergeError)!![0] = "subscription deleted during refresh"
                            return@__lam13 false
                        }
                        if (!(current)!!.settingsFingerprint()
                                .equals(fp304)) {
                            (mergeError)!![0] = "subscription changed during refresh"
                            return@__lam13 false
                        }
                        var snap309 = arrayOf<Any?>((current)!!.title,(current)!!.announce,(current)!!.supportUrl,(current)!!.quotaPeriod,(current)!!.uploadBytes,(current)!!.downloadBytes,(current)!!.totalBytes,(current)!!.expireAtSec,(current)!!.updateIntervalHours,(current)!!.deviceLimit,(current)!!.webPageUrl)
                        var prevUpdated309 = (current)!!.lastUpdatedAt
                        (current)!!.applyHeaders((r)!!.headers, true)
                        (current)!!.lastUpdatedAt = System.currentTimeMillis()
                        (current)!!.lastError = (if ((r)!!.truncated) "truncated-500" else "")
                        for (pr in ((d)!!.profiles)!!) {
                            if (pr != null) consentCandidateIds309.add((pr)!!.id)
                        }
                        for (pr in ((r)!!.profiles)!!) {
                            if (pr != null) consentCandidateIds309.add((pr)!!.id)
                        }
                        var merged: Subscription.MergeResult? = Subscription.merge((d)!!.profiles, current, (r)!!.profiles, (store)!!.getSelectedId(), (r)!!.truncated)
                        consentCandidateIds309.addAll(((merged)!!.removedIds)!!)
                        consentCandidateIds309.addAll(((merged)!!.idRemap)!!.keys)
                        if ((merged)!!.filterEmptied || (merged)!!.shrinkGuarded) {
                            // Keep profiles + last success + header fields.
                            (current)!!.title = snap309[0] as String?; (current)!!.announce = snap309[1] as String?
                            (current)!!.supportUrl = snap309[2] as String?; (current)!!.quotaPeriod = snap309[3] as String?
                            (current)!!.webPageUrl = snap309[10] as String?
                            (current)!!.uploadBytes = snap309[4] as Long; (current)!!.downloadBytes = snap309[5] as Long
                            (current)!!.totalBytes = snap309[6] as Long; (current)!!.expireAtSec = snap309[7] as Long
                            (current)!!.updateIntervalHours = snap309[8] as Long; (current)!!.deviceLimit = snap309[9] as Int
                            (current)!!.lastError = if ((merged)!!.filterEmptied) "filter-emptied" else "partial-shrink-kept"
                            (current)!!.lastUpdatedAt = prevUpdated309
                            (current)!!.recordFailure309(System.currentTimeMillis())
                        } else if ((r)!!.truncated) {
                            // Truncated is not success: backoff, keep error.
                            (current)!!.recordFailure309(System.currentTimeMillis())
                        } else {
                            (current)!!.recordSuccess309(System.currentTimeMillis())
                        }
                        // Consent of refresh-removed profiles must
                        // not revive (cleared after save below via
                        // merged.removedIds).
                        if ((merged)!!.capped > 0
                            && ((current)!!.lastError ?: "").isEmpty()) {
                            // Capped merge disclosed (audit
                            // v3.04 third pass), never silent.
                            (current)!!.lastError =
                                "capped-" + (merged)!!.capped
                        }
                        (d)!!.profiles = (merged)!!.profiles
                        // Favorites follow idRemap (rows 13/42).
                        if (!(((merged)!!.idRemap)!!.isEmpty())) {
                            var favRaw: String? = ((d)!!.settings)!!.get("favoriteIds")
                            if (((favRaw != null) && !((favRaw)!!.isEmpty()))) {
                                var favPrefix: String? = (if ((favRaw)!!.startsWith("s:")) "s:" else "")
                                var favBody: String? = (favRaw)!!.substring((favPrefix)!!.length)
                                var favOut: MutableList<String?>? = ArrayList<String?>()
                                for (fid in (favBody)!!.split(",")) {
                                    var mapped: String? = ((merged)!!.idRemap)!!.get(fid)
                                    var v: String? = (if ((mapped == null)) fid else mapped)
                                    if (!((favOut)!!.contains(v))) (favOut)!!.add(v)
                                }
                                ((d)!!.settings)!!.put("favoriteIds", (favPrefix + (favOut)!!.joinToString(",")))
                            }
                        }
                        (d)!!.selectedId = (merged)!!.selectedId
                        (store)!!.setSelectedId((merged)!!.selectedId)
                        (mergedBox)!![0] = merged
                        (currentBox)!![0] = current
                        return@__lam13 true
                    } } })
                    if (((mergeError)!![0] != null)) {
                        if ((mergeError)!![0]!!
                                .contains("changed during refresh")
                            && attempt == 0) {
                            // One retry with fresh settings.
                            var fresh304: Subscription? = null
                            for (s2 in (store)!!.loadSubscriptions()!!) {
                                if (((s2)!!.id)!!
                                        .equals((sub)!!.id)) {
                                    fresh304 = s2
                                }
                            }
                            if (fresh304 == null) {
                                throw Exception((mergeError)!![0])
                            }
                            attemptSub = fresh304
                            attempt++
                            continue
                        }
                        throw Exception((mergeError)!![0])
                    }
                    if ((!(saved) || ((mergedBox)!![0] == null))) {
                        throw Exception("subscription save failed")
                    }
                    run {
                        var finalIds309 = ((mergedBox)!![0]!!.profiles)!!.mapNotNull { it?.id }.toSet()
                        // Final-set rule: cap-dropped, remapped and
                        // refresh-removed ids absent from the saved
                        // final set clear consent; any id still in
                        // the final set keeps it. This runs only
                        // after the successful save above.
                        for (rid in StoreData.consentIdsToClear(
                                consentCandidateIds309, finalIds309)) {
                            try { (store)!!.clearAllowInsecureConsent(listOf(rid)) } catch (ignored: Throwable) {}
                        }
                    }
                    // Live favoriteIds pref follows idRemap too
                    // (Typed settings snapshot prefix kept).
                    run {
                        var remap309 = (mergedBox)!![0]!!.idRemap
                        if (remap309 != null && !(remap309)!!.isEmpty()) {
                            var liveFav: String? = (store)!!.getStr("favoriteIds", "")
                            if (liveFav != null && !(liveFav)!!.isEmpty()) {
                                var favPrefix: String? = (if ((liveFav)!!.startsWith("s:")) "s:" else "")
                                var favOut: MutableList<String?>? = ArrayList<String?>()
                                for (fid in ((liveFav)!!.substring((favPrefix)!!.length)).split(",")) {
                                    var v: String? = (remap309)!!.get(fid) ?: fid
                                    if (!((favOut)!!.contains(v))) (favOut)!!.add(v)
                                }
                                (store)!!.setStrCommit("favoriteIds", (favPrefix + (favOut)!!.joinToString(",")))
                            }
                        }
                    }
                    schedule(ctx, (currentBox)!![0])
                    return (mergedBox)!![0]
                }
            } catch (e: Throwable) {
                // Manual/first refresh failure records lastError,
                // persistent backoff and schedules retry too
                // (ali pc F3); connecting-defer is transient:
                // short error backoff, not a full interval:
                // short retry, no persistent red error. A stale
                // error never lands on a record edited during
                // the fetch (fingerprint mismatch).
                try {
                    var deferred: Boolean = java.lang.String.valueOf((e)!!.message).contains("deferred while connecting")
                    // next-2: no error save on degraded view
                    if (StoreData.isReadOnlyDegradedStatus((Store(ctx)).encryptionStatus())) throw (e)!!
                    var errBox: Array<Subscription?>? = arrayOfNulls<Subscription>(1)
                    val fpErr = fetchFingerprint
                    (Store(ctx)).updateDataBackground(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lamErr@{
                        for (s2 in ((d)!!.subscriptions)!!) {
                            if (((s2)!!.id)!!.equals((sub)!!.id)) {
                                if (!(s2)!!.settingsFingerprint()
                                        .equals(fpErr)) {
                                    return@__lamErr false
                                }
                                if (!(deferred) && !java.lang.String.valueOf((e)!!.message).contains("already running")) {
                                    (s2)!!.lastError = Health.redact(java.lang.String.valueOf((e)!!.message))
                                    (s2)!!.recordFailure309(System.currentTimeMillis())
                                } else if (deferred) {
                                    (s2)!!.nextRetryAt = System.currentTimeMillis() + 300000L
                                    (s2)!!.nextRetryAtMs = (s2)!!.nextRetryAt
                                }
                                (errBox)!![0] = s2
                                return@__lamErr true
                            }
                        }
                        return@__lamErr false
                    } } })
                    if ((errBox)!![0] != null) {
                        if (deferred) {
                            scheduleAt(ctx, (errBox)!![0]!!, System.currentTimeMillis() + 300000L)
                        } else {
                            var streak4: Int = (FAIL_STREAK[(sub)!!.id] ?: 0) + 1
                            FAIL_STREAK[((sub)!!.id)!!] = streak4
                            scheduleAt(ctx, (errBox)!![0]!!,
                                System.currentTimeMillis() + backoffMs(streak4))
                        }
                    } else {
                        // Edited/deleted during fetch: arm from
                        // the fresh records, stamp nothing.
                        scheduleAll(ctx)
                    }
                } catch (ignored: Throwable) {
                }
                throw (e)!!
            } finally {
                (REFRESHING)!!.remove((sub)!!.id)
            }
        }
        @JvmStatic fun refreshDue(ctx: Context?): Int {
            var store: Store? = Store(ctx)
            var done: Int = 0
            var now: Long = System.currentTimeMillis()
            __loop15@ for (sub in ((store)!!.loadSubscriptions())!!) {
                if (!((sub)!!.isDue(now))) {
                    continue@__loop15
                }
                try {
                    refresh(ctx, sub)
                    done++
                } catch (e: Throwable) {
                    // refresh() already recorded lastError +
                    // backoff on the fresh record (audit v3.04
                    // third pass): recording again here doubled
                    // failCount and could stamp a stale error
                    // onto an edited record.
                    try { scheduleAll(ctx) } catch (ignored: Throwable) { }
                }
            }
            return done
        }
        @JvmStatic fun scheduleAll(ctx: Context?) {
            try {
                var due309 = false
                __loop18@ for (sub in (Store(ctx).loadSubscriptions())!!) {
                    schedule(ctx, sub)
                    if ((sub)!!.isDue(System.currentTimeMillis())) due309 = true
                }
                // Boot/update/app-open: overdue subs go straight to
                // the network JobService, alarm is only fallback.
                if (due309) FetchJobService.schedule(ctx, FetchJobService.KIND_SUB)
            } catch (e: Throwable) {
                // batch8-priv11: schedule failure is visible in log,
                // not silently swallowed.
                try { IcyVpnService.logRaw("schedule failed: " + (e)!!.javaClass.simpleName) } catch (ignored2: Throwable) {}
            }
        }
        @JvmStatic fun schedule(ctx: Context?, sub: Subscription?) {
            try {
                var am: AlarmManager? = (((ctx)!!.getSystemService(Context.ALARM_SERVICE)) as AlarmManager?)
                if ((am == null)) {
                    return
                }
                var now: Long = System.currentTimeMillis()
                var at: Long = (sub)!!.nextDueAt(now)
                // Never shorten a later alarm (audit v3.04
                // third pass): scheduleAll with a stale object
                // used to pull a 6h backoff retry back to
                // 1 minute. The fresh stored record wins.
                try {
                    for (s2 in Store(ctx).loadSubscriptions()!!) {
                        if (((s2)!!.id)!!.equals((sub)!!.id)) {
                            if (!(s2)!!.enabled || !(s2)!!.autoUpdate) {
                                at = -1L
                            } else {
                                at = Math.max(at,
                                    (s2)!!.nextDueAt(now))
                                at = Math.max(at,
                                    (s2)!!.nextRetryAtMs)
                            }
                        }
                    }
                } catch (ignored: Throwable) {
                }
                if (((at >= (0).toLong()) && (at <= now))) {
                    at = now + backoffMs(FAIL_STREAK[(sub)!!.id] ?: 1)
                }
                var pi: PendingIntent? = pendingIntent(ctx, sub)
                if ((at < (0).toLong())) {
                    (am)!!.cancel((pi)!!)
                    return
                }
                if ((Build.VERSION.SDK_INT >= 23)) {
                    (am)!!.setAndAllowWhileIdle(AlarmManager.RTC /* item 28: non-critical */, at, (pi)!!)
                } else {
                    (am)!!.`set`(AlarmManager.RTC /* item 28: non-critical */, at, (pi)!!)
                }
            } catch (ignored: Throwable) {
            }
        }
        @JvmStatic fun scheduleAt(ctx: Context?, sub: Subscription?, atMsIn: Long) {
            var atMs: Long = atMsIn
            // A short defer must not shorten a later backoff
            // alarm either.
            try {
                for (s2 in Store(ctx).loadSubscriptions()!!) {
                    if (((s2)!!.id)!!.equals((sub)!!.id)) {
                        // Row 14: fresh stored autoUpdate wins over
                        // a stale passed-in object; cancel, never
                        // re-arm a subscription turned off since.
                        if (!((s2)!!.enabled) || !((s2)!!.autoUpdate)) { cancel(ctx, s2); return }
                        atMs = Math.max(atMs, (s2)!!.nextRetryAtMs)
                    }
                }
            } catch (ignored: Throwable) {
            }
            try {
                // Short backoff never re-arms a subscription whose
                // auto-update the user turned off (row 14).
                if (((sub == null) || !((sub)!!.enabled) || !((sub)!!.autoUpdate))) {
                    return
                }
                var am: AlarmManager? = (((ctx)!!.getSystemService(Context.ALARM_SERVICE)) as AlarmManager?)
                if ((am == null)) {
                    return
                }
                var pi: PendingIntent? = pendingIntent(ctx, sub)
                if ((Build.VERSION.SDK_INT >= 23)) {
                    (am)!!.setAndAllowWhileIdle(AlarmManager.RTC /* item 28: non-critical */, atMs, (pi)!!)
                } else {
                    (am)!!.`set`(AlarmManager.RTC /* item 28: non-critical */, atMs, (pi)!!)
                }
            } catch (ignored: Throwable) {
            }
        }
        @JvmStatic fun cancel(ctx: Context?, sub: Subscription?) {
            try {
                var am: AlarmManager? = (((ctx)!!.getSystemService(Context.ALARM_SERVICE)) as AlarmManager?)
                if (((am == null) || (sub == null))) {
                    return
                }
                (am)!!.cancel((pendingIntent(ctx, sub))!!)
            } catch (ignored: Throwable) {
            }
        }
        @JvmStatic fun cancelAll(ctx: Context?, subs: MutableList<Subscription?>?) {
            if ((subs == null)) {
                return
            }
            __loop19@ for (sub in (subs)!!) {
                cancel((ctx)!!, sub)
            }
        }
        private @JvmStatic fun pendingIntent(ctx: Context?, sub: Subscription?): PendingIntent? {
            var i: Intent? = ((Intent(ctx, SubscriptionFetcher.SubAlarmReceiver::class.java).setAction("com.ali.icyng.SUB_REFRESH"))!!.setData(android.net.Uri.parse(("icyng://sub/" + android.net.Uri.encode((sub)!!.id)))))!!.putExtra("subId", ((sub)!!.id)!!)
            var flags: Int = (PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            return PendingIntent.getBroadcast(ctx, ((sub)!!.id)!!.hashCode(), (i)!!, flags)
        }
        /** Exponential failure backoff (batch4-35):
         *  5m, 15m, 1h, 6h cap; never a 1-minute loop. */
        @JvmStatic fun backoffMs(streak: Int): Long {
            return when {
                streak <= 1 -> 5L * 60000L
                streak == 2 -> 15L * 60000L
                streak == 3 -> 60L * 60000L
                else -> 6L * 3600000L
            }
        }
    }
}
