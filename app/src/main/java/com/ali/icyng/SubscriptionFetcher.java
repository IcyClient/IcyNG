package com.ali.icyng;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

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
public final class SubscriptionFetcher {
    private SubscriptionFetcher() {}

    public static class Result {
        public List<Profile> profiles;
        public Map<String, String> headers = new HashMap<>();
        public boolean truncated = false;
    }

    public static Result fetch(String url) throws Exception { return fetch(url, null); }

    private static final class RawResponse {
        int code;
        final Map<String, String> headers = new HashMap<>();
        byte[] body = new byte[0];
    }

    public static Result fetch(String url, Subscription sub) throws Exception {
        boolean allowHttp = sub != null && sub.allowInsecureHttp;
        String err = Subscription.validateUrl(url, allowHttp);
        if (!err.isEmpty()) throw new IllegalArgumentException("invalid subscription url: " + err);
        Result r = new Result();
        // Overall deadline across redirects and body: per-hop
        // timeouts alone let a slow-drip server hold the refresh
        // indefinitely (audit v2.32).
        long deadlineMs = System.currentTimeMillis() + 90_000;
        String current = url.trim();
        String origin = current;
        for (int hop = 0; hop <= Subscription.MAX_REDIRECTS; hop++) {
            // Connecting/Reconnecting: no proven SOCKS yet and own
            // package bypasses TUN; direct fetch leaks IP/DNS and
            // the subscription token URL (audit v2.38). Defer.
            if (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING)
                throw new Exception("fetch deferred while connecting");
            // Own package is disallowed from TUN, so a plain fetch
            // leaks the real IP/DNS mid-session. Ride the live
            // session SOCKS when connected (audit v2.33); the dial
            // then happens at the tunnel exit, not on the LAN.
            // Direct fetches resolve once, refuse any non-public
            // answer (DNS rebinding), and dial that pinned address
            // with TLS SNI + hostname verification for the name.
            java.util.Map<String, String> hopHeaders =
                    Subscription.headersForHop(
                            requestHeaders(sub), origin, current);
            RawResponse resp = (IcyVpnService.running
                    && IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED)
                    ? fetchViaSocks(current, hopHeaders, deadlineMs)
                    : fetchDirectPinned(current, hopHeaders, deadlineMs);
            if (resp.code >= 300 && resp.code < 400) {
                String loc = resp.headers.get("location");
                if (loc == null || hop == Subscription.MAX_REDIRECTS) {
                    throw new Exception("too many redirects");
                }
                URL next = new URL(new URL(current), loc);
                // No https -> http downgrade on redirect; http is
                // followed only when the user opted in AND the
                // original subscription URL itself was http.
                boolean allowNextHttp = allowHttp
                        && current.toLowerCase(java.util.Locale.ROOT)
                                .startsWith("http://");
                String rerr = Subscription.validateUrl(
                        next.toString(), allowNextHttp);
                if (!rerr.isEmpty()) {
                    throw new Exception(
                            "redirect refused (" + rerr + ")");
                }
                current = next.toString();
                continue;
            }
            if (resp.code < 200 || resp.code >= 300) {
                throw new Exception("HTTP " + resp.code);
            }
            r.headers.putAll(resp.headers);
            String body = new String(resp.body, StandardCharsets.UTF_8);
            Profile.ImportResult parsed = Profile.parseImportResult(
                    Profile.decodeSubscription(body));
            List<Profile> found = parsed.profiles;
            if (parsed.truncated
                    || found.size() > Subscription.MAX_PROFILES_PER_SUB)
                r.truncated = true;
            r.profiles = Subscription.capProfiles(found);
            return r;
        }
        throw new Exception("too many redirects");
    }

    private static Map<String, String> requestHeaders(Subscription sub) {
        if (sub != null) return sub.requestHeaders();
        Map<String, String> h = new java.util.LinkedHashMap<>();
        h.put("User-Agent", Subscription.DEFAULT_USER_AGENT);
        h.put("Accept", "text/plain, */*");
        return h;
    }

    private static RawResponse fetchViaSocks(String url,
            java.util.Map<String, String> headers,
                                             long deadlineMs) throws Exception {
        // Domain-form SOCKS with the ephemeral pair (audit
        // v2.49): java.net.Proxy resolved the subscription host
        // locally (DNS leak) and could not authenticate.
        long remain = deadlineMs - System.currentTimeMillis();
        if (remain <= 0) throw new Exception("fetch deadline");
        int timeout = (int) Math.min(30_000, remain);
        Health.SocksHttpResponse r = Health.fetchViaSocks(
                IcyVpnService.sessionSocksPort,
                IcyVpnService.sessionLoopbackUser,
                IcyVpnService.sessionLoopbackPass,
                url, headers, timeout,
                Subscription.MAX_BODY_BYTES);
        RawResponse resp = new RawResponse();
        resp.code = r.status;
        resp.headers.putAll(r.headers);
        if (resp.code >= 200 && resp.code < 300) {
            resp.body = r.body;
        }
        return resp;
    }

    private static byte[] readCapped(InputStream in, long deadlineMs)
            throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] chunk = new byte[16384];
        int n;
        while ((n = in.read(chunk)) >= 0) {
            if (System.currentTimeMillis() > deadlineMs)
                throw new Exception("fetch deadline");
            buf.write(chunk, 0, n);
            if (buf.size() > Subscription.MAX_BODY_BYTES) {
                throw new Exception("subscription body too large (>2 MiB)");
            }
        }
        return buf.toByteArray();
    }

    /** Direct fetch with DNS-rebinding defense: resolve the host
     *  once, refuse unless EVERY answer is public, then dial the
     *  pinned address (no second resolution for the dialer to
     *  rebind). TLS uses the original hostname for SNI and
     *  endpoint identification, so pinning does not weaken
     *  certificate verification. */
    private static RawResponse fetchDirectPinned(String url,
            java.util.Map<String, String> headers,
            long deadlineMs) throws Exception {
        java.net.URI uri = new java.net.URI(url);
        String host = uri.getHost();
        boolean https = "https".equalsIgnoreCase(uri.getScheme());
        int port = uri.getPort() > 0 ? uri.getPort() : (https ? 443 : 80);
        // DNS race (audit v2.52): resolution ran before any
        // gate recheck/cancel registration, so connecting
        // mid-resolve leaked the query and the dial. Recheck
        // before and after resolving; never dial once the
        // connecting window has opened.
        if (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING)
            throw new Exception("fetch deferred while connecting");
        java.net.InetAddress[] addrs =
                java.net.InetAddress.getAllByName(host);
        if (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING
                || System.currentTimeMillis() > deadlineMs)
            throw new Exception("fetch deferred while connecting");
        List<String> ips = new java.util.ArrayList<>();
        for (java.net.InetAddress a : addrs) ips.add(a.getHostAddress());
        if (!Subscription.resolvedAddressesAllowed(ips)) {
            throw new Exception("subscription host resolves to a "
                    + "non-public address (DNS rebinding refused)");
        }
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty()
                ? "/" : uri.getRawPath();
        if (uri.getRawQuery() != null) path += "?" + uri.getRawQuery();
        Exception last = null;
        for (java.net.InetAddress addr : addrs) {
            long remain = deadlineMs - System.currentTimeMillis();
            if (remain <= 0) throw new Exception("fetch deadline");
            java.net.Socket socket = new java.net.Socket();
            Runnable cancelFetch = Health.registerDirectFetch(
                    () -> { try { socket.close(); }
                            catch (Throwable ignored) {} });
            try {
                if (IcyVpnService.statusCode
                        == IcyVpnService.ST_CONNECTING)
                    throw new Exception(
                            "fetch deferred while connecting");
                socket.connect(new InetSocketAddress(addr, port),
                        (int) Math.min(15000, remain));
                socket.setSoTimeout((int) Math.min(20000,
                        Math.max(1, deadlineMs
                                - System.currentTimeMillis())));
                java.net.Socket conn = socket;
                if (https) {
                    javax.net.ssl.SSLSocketFactory factory =
                            (javax.net.ssl.SSLSocketFactory)
                            javax.net.ssl.SSLSocketFactory.getDefault();
                    javax.net.ssl.SSLSocket tls =
                            (javax.net.ssl.SSLSocket) factory
                                    .createSocket(socket, host, port, true);
                    javax.net.ssl.SSLParameters params =
                            tls.getSSLParameters();
                    // SNIHostName rejects IP literals: omit SNI
                    // for them, endpoint identification stays on
                    // (audit v2.45).
                    if (!Routing.isIpLiteral(host))
                        params.setServerNames(java.util.Collections
                                .singletonList(
                                        new javax.net.ssl.SNIHostName(host)));
                    params.setEndpointIdentificationAlgorithm("HTTPS");
                    tls.setSSLParameters(params);
                    tls.startHandshake();
                    conn = tls;
                }
                StringBuilder req = new StringBuilder();
                req.append("GET ").append(path).append(" HTTP/1.1\r\n");
                req.append("Host: ").append(host.contains(":")
                        ? "[" + host + "]" : host);
                if (uri.getPort() > 0) req.append(':').append(port);
                req.append("\r\n");
                for (Map.Entry<String, String> e
                        : headers.entrySet()) {
                    if (e.getKey().equalsIgnoreCase("host")) continue;
                    req.append(e.getKey()).append(": ")
                            .append(e.getValue()).append("\r\n");
                }
                req.append("Accept-Encoding: identity\r\n");
                req.append("Connection: close\r\n\r\n");
                conn.getOutputStream().write(req.toString()
                        .getBytes(StandardCharsets.UTF_8));
                conn.getOutputStream().flush();
                RawResponse resp = readHttpResponse(
                        conn.getInputStream(), deadlineMs);
                try { conn.close(); } catch (Exception ignored) {}
                return resp;
            } catch (Exception e) {
                // Connecting began mid-fetch: cancelled direct
                // fetch is final, never retry next address.
                if (IcyVpnService.statusCode
                        == IcyVpnService.ST_CONNECTING) throw e;
                last = e;
                try { socket.close(); } catch (Exception ignored) {}
                // A rebinding refusal or deadline is final; a
                // connect failure may try the next public answer.
                if (System.currentTimeMillis() > deadlineMs) throw e;
            } finally {
                Health.unregisterDirectFetch(cancelFetch);
            }
        }
        throw last != null ? last : new Exception("fetch failed");
    }

    static RawResponse readHttpResponse(InputStream in,
            long deadlineMs) throws Exception {
        // Skip interim 1xx (v2.56): headers only, final follows.
        for (int interim = 0; ; interim++) {
            RawResponse resp = readHttpResponseOnce(in, deadlineMs);
            if (!Health.isInterimStatus(resp.code)) return resp;
            if (interim >= 5) throw new Exception(
                    "too many interim responses");
        }
    }

    private static RawResponse readHttpResponseOnce(InputStream in,
            long deadlineMs) throws Exception {
        // Header block, capped.
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int matched = 0;
        int b;
        while ((b = in.read()) >= 0) {
            head.write(b);
            if (head.size() > 65536) throw new Exception("headers too large");
            if (System.currentTimeMillis() > deadlineMs)
                throw new Exception("fetch deadline");
            matched = (b == "\r\n\r\n".charAt(matched)) ? matched + 1
                    : (b == '\r' ? 1 : 0);
            if (matched == 4) break;
        }
        String[] lines = head.toString("UTF-8").split("\r\n");
        if (lines.length == 0 || !lines[0].startsWith("HTTP/")) {
            throw new Exception("bad HTTP response");
        }
        RawResponse resp = new RawResponse();
        String[] status = lines[0].split(" ", 3);
        resp.code = status.length > 1
                ? Integer.parseInt(status[1]) : 0;
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) {
                resp.headers.put(lines[i].substring(0, colon).trim()
                        .toLowerCase(java.util.Locale.ROOT),
                        lines[i].substring(colon + 1).trim());
            }
        }
        if (resp.code < 200 || resp.code >= 300) return resp;
        String te = resp.headers.getOrDefault(
                "transfer-encoding", "").toLowerCase(java.util.Locale.ROOT);
        if (te.contains("chunked")) {
            resp.body = readChunked(in, deadlineMs);
        } else if (resp.headers.containsKey("content-length")) {
            long len = Long.parseLong(resp.headers.get("content-length"));
            if (len < 0 || len > Subscription.MAX_BODY_BYTES) {
                throw new Exception("subscription body too large (>2 MiB)");
            }
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            byte[] chunk = new byte[16384];
            long left = len;
            while (left > 0) {
                int n = in.read(chunk, 0,
                        (int) Math.min(chunk.length, left));
                if (n < 0) throw new Exception(
                        "subscription body truncated");
                if (System.currentTimeMillis() > deadlineMs)
                    throw new Exception("fetch deadline");
                buf.write(chunk, 0, n);
                left -= n;
            }
            resp.body = buf.toByteArray();
        } else {
            resp.body = readCapped(in, deadlineMs);
        }
        return resp;
    }

    static byte[] readChunked(InputStream in, long deadlineMs)
            throws Exception {
        // Overflow-safe cap + slow-drip deadline live in
        // Health.readChunkedBody (audit v2.52, JVM-tested).
        try {
            return Health.readChunkedBody(in, deadlineMs,
                    Subscription.MAX_BODY_BYTES);
        } catch (Exception e) {
            if ("body too large".equals(e.getMessage()))
                throw new Exception(
                        "subscription body too large (>2 MiB)");
            throw e;
        }
    }

    /** Fetch + non-destructive merge + persist. Returns merge stats. */
    private static final java.util.Set<String> REFRESHING =
            java.util.concurrent.ConcurrentHashMap.newKeySet();
    public static Subscription.MergeResult refresh(Context ctx, Subscription sub) throws Exception {
        if (!REFRESHING.add(sub.id)) {
            throw new Exception("refresh already running");
        }
        try {
        Store store = new Store(ctx);
        Result r = fetch(sub.url, sub);
        if (r.profiles == null || r.profiles.isEmpty()) {
            // HTML error/empty/new format: keep existing profiles,
            // do not mark updated.
            throw new Exception("empty subscription response");
        }
        // Atomic merge: a concurrent refresh/UI edit between
        // load and save must not be lost (audit v2.33).
        final Subscription.MergeResult[] mergedBox =
                new Subscription.MergeResult[1];
        final Subscription[] currentBox = new Subscription[1];
        final String[] mergeError = new String[1];
        boolean saved = store.updateData(d -> {
            // Deleted/edited during the slow fetch: never
            // resurrect it or revert edits with the stale object.
            Subscription current = null;
            for (Subscription s2 : d.subscriptions) {
                if (s2.id.equals(sub.id)) current = s2;
            }
            if (current == null) {
                mergeError[0] = "subscription deleted during refresh";
                return false;
            }
            if (!current.url.equals(sub.url)) {
                mergeError[0] = "subscription changed during refresh";
                return false;
            }
            current.applyHeaders(r.headers);
            current.lastUpdatedAt = System.currentTimeMillis();
            current.lastError = r.truncated ? "truncated-500" : "";
            Subscription.MergeResult merged = Subscription.merge(
                    d.profiles, current, r.profiles,
                    store.getSelectedId(), r.truncated);
            d.profiles = merged.profiles;
            d.selectedId = merged.selectedId;
            // Write pref inside the same lock so a user selection
            // right after merge is not overwritten (audit v2.38).
            store.setSelectedId(merged.selectedId);
            mergedBox[0] = merged;
            currentBox[0] = current;
            return true;
        });
        if (mergeError[0] != null) throw new Exception(mergeError[0]);
        if (!saved || mergedBox[0] == null) {
            throw new Exception("subscription save failed");
        }
        schedule(ctx, currentBox[0]);
        return mergedBox[0];
        } finally { REFRESHING.remove(sub.id); }
    }

    /** Refresh every due subscription; failures recorded, never fatal. */
    public static int refreshDue(Context ctx) {
        Store store = new Store(ctx);
        int done = 0;
        long now = System.currentTimeMillis();
        for (Subscription sub : store.loadSubscriptions()) {
            if (!sub.isDue(now)) continue;
            try {
                refresh(ctx, sub);
                done++;
            } catch (Throwable e) {
                // Record only lastError on the FRESH copy: upserting
                // the stale pre-fetch object reverted user edits
                // made during the fetch (audit v2.33). Deleted
                // during refresh stays deleted.
                String err = Health.redact(String.valueOf(e.getMessage()));
                Subscription[] freshBox = new Subscription[1];
                try {
                    store.updateData(d -> {
                        for (Subscription s2 : d.subscriptions) {
                            if (s2.id.equals(sub.id)) {
                                s2.lastError = err;
                                freshBox[0] = s2;
                                return true;
                            }
                        }
                        return false;
                    });
                } catch (Throwable ignored) {}
                if (freshBox[0] != null) schedule(ctx, freshBox[0]);
            }
        }
        return done;
    }

    // ------------------------------------------------------------- alarms

    public static void scheduleAll(Context ctx) {
        try {
            for (Subscription sub : new Store(ctx).loadSubscriptions()) schedule(ctx, sub);
        } catch (Throwable ignored) {}
    }

    public static void schedule(Context ctx, Subscription sub) {
        try {
            AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            if (am == null) return;
            long now = System.currentTimeMillis();
            long at = sub.nextDueAt(now);
            // Overdue (e.g. after a failed refresh): back off instead of
            // busy-looping the alarm.
            if (at >= 0 && at <= now) at = now + 15L * 60_000L;
            PendingIntent pi = pendingIntent(ctx, sub);
            if (at < 0) {
                am.cancel(pi);
                return;
            }
            // Inexact: no SCHEDULE_EXACT_ALARM permission, battery friendly.
            if (Build.VERSION.SDK_INT >= 23) {
                am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, at, pi);
            } else {
                am.set(AlarmManager.RTC_WAKEUP, at, pi);
            }
        } catch (Throwable ignored) {
            // On-open refresh still covers due subscriptions.
        }
    }

    /** Cancel the refresh alarm for one subscription. */
    public static void cancel(Context ctx, Subscription sub) {
        try {
            AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            if (am == null || sub == null) return;
            am.cancel(pendingIntent(ctx, sub));
        } catch (Throwable ignored) {}
    }

    public static void cancelAll(Context ctx, List<Subscription> subs) {
        if (subs == null) return;
        for (Subscription sub : subs) cancel(ctx, sub);
    }

    

    
    private static PendingIntent pendingIntent(Context ctx, Subscription sub) {
        Intent i = new Intent(ctx, SubAlarmReceiver.class)
                .setAction("com.ali.icyng.SUB_REFRESH")
                .setData(android.net.Uri.parse(
                        "icyng://sub/" + android.net.Uri.encode(sub.id)))
                .putExtra("subId", sub.id);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE;
        return PendingIntent.getBroadcast(ctx, sub.id.hashCode(), i, flags);
    }

    /** Alarm target: refresh due subscriptions in the background. */
    public static class SubAlarmReceiver extends BroadcastReceiver {
        @Override
        public void onReceive(Context ctx, Intent intent) {
            // Re-arm first: if the process is killed during the long
            // fetch, the next alarm still exists (audit v2.27).
            try { scheduleAll(ctx); } catch (Throwable ignored) {}
            // JobService, not goAsync (v2.56): see FetchJobService.
            FetchJobService.schedule(ctx, FetchJobService.KIND_SUB);
        }
    }

    
}
