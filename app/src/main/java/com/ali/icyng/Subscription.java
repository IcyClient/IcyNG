package com.ali.icyng;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Multi-subscription model + pure merge/header/due logic (JVM-testable).
 * A refresh is non-destructive: manual and selected profiles always
 * survive; only profiles owned by the refreshed subscription that
 * vanished from the new body are removed.
 */
public class Subscription {
    public String id = "";
    public String url = "";
    public String title = "";          // profile-title header or user label
    public String announce = "";       // announce header (decoded)
    public String supportUrl = "";     // support-url header
    public long uploadBytes = -1;      // subscription-userinfo
    public long downloadBytes = -1;
    public long totalBytes = -1;       // 0/-1 = unlimited/unknown
    public long expireAtSec = -1;      // epoch seconds, -1 unknown, 0 never
    public long updateIntervalHours = -1; // profile-update-interval
    public long lastUpdatedAt = 0;     // epoch ms
    public boolean autoUpdate = true;
    public String lastError = "";
    public String quotaPeriod = "";   // daily|weekly|monthly|... from headers
    public int deviceLimit = -1;      // from headers when the panel sends it
    // ---- user edit fields (owner: full subscription editing).
    // User values win over response headers on every refresh.
    public String userTitle = "";     // explicit name; header never overwrites
    public String userAgent = "";     // "" = default IcyNG UA
    public final LinkedHashMap<String, String> customHeaders =
            new LinkedHashMap<>();
    public String filterInclude = ""; // comma keywords, any match keeps
    public String filterExclude = ""; // comma keywords, any match drops
    public String overrideAddress = ""; // dial address for every profile
    public int overridePort = 0;        // 0 = keep profile port
    public long userIntervalHours = -1; // -1 = header/default interval
    public boolean allowInsecureHttp = false; // explicit user opt-in only
    public String fetchProxyId = "";  // entry proxy profile id for fetching
    public String exitProxyId = "";   // exit node profile id (Aether exit)

    public Subscription() {}
    public Subscription(String url) {
        this.url = url == null ? "" : url.trim();
        this.id = idForUrl(this.url);
    }

    public static String idForUrl(String url) {
        return "s" + Profile.sha256Hex(url == null ? "" : url.trim()).substring(0, 16);
    }

    /** Edit name/link in place with a STABLE id: profiles owned
     *  by this subscription stay owned after a URL change, so a
     *  refresh replaces them instead of leaving the previous
     *  ones behind as orphans. Link must be HTTPS unless the
     *  user explicitly opted into insecure HTTP. Returns error
     *  code or "" (nothing changes on error). */
    public String editNameAndUrl(String newTitle, String newUrl) {
        String u = newUrl == null ? "" : newUrl.trim();
        String err = validateUrl(u, allowInsecureHttp);
        if (!err.isEmpty()) return err;
        if (newTitle != null) {
            userTitle = cap(Profile.sanitizeName(newTitle.trim()), 120);
        }
        url = u;
        if (id == null || id.isEmpty()) id = idForUrl(u);
        return "";
    }

    public boolean isHttp() {
        return url.toLowerCase(Locale.ROOT).startsWith("http://");
    }
    public long usedBytes() {
        if (uploadBytes < 0 && downloadBytes < 0) return -1;
        return Math.max(0, uploadBytes) + Math.max(0, downloadBytes);
    }
    public long remainingBytes() {
        if (totalBytes <= 0 || usedBytes() < 0) return -1;
        return Math.max(0, totalBytes - usedBytes());
    }
    public boolean isExpired(long nowSec) {
        return expireAtSec > 0 && nowSec > expireAtSec;
    }
    /** Used quota percent 0..100, or -1 when unknown/unlimited. */
    public int quotaPercent() {
        if (totalBytes <= 0 || usedBytes() < 0) return -1;
        long used = usedBytes();
        if (used >= totalBytes) return 100;
        // Overflow-safe (used*100 wraps on huge panel values).
        long pct = (long) ((double) used * 100.0 / (double) totalBytes);
        return (int) Math.max(0, Math.min(100, pct));
    }
    /** Whole days until expiry; -1 unknown/never, negative = expired. */
    public long daysLeft(long nowSec) {
        if (expireAtSec <= 0) return -1;
        long diff = expireAtSec - nowSec;
        if (diff < 0) return -1 - ((-diff - 1) / 86400L);
        return diff / 86400L;
    }
    public boolean isExpiringSoon(long nowSec) {
        long d = daysLeft(nowSec);
        return d >= 0 && d <= 7;
    }
    public boolean isQuotaLow() {
        int p = quotaPercent();
        return p >= 90;
    }
    public String displayTitle() {
        if (userTitle != null && !userTitle.trim().isEmpty())
            return cap(Profile.sanitizeName(userTitle.trim()), 120);
        if (!title.isEmpty()) return title;
        // Common "#Title" URL fragment (MITM/Serverless/free).
        int hash = url == null ? -1 : url.indexOf('#');
        if (hash >= 0 && hash + 1 < url.length()) {
            try {
                String frag = java.net.URLDecoder.decode(
                        url.substring(hash + 1), "UTF-8").trim();
                if (!frag.isEmpty()) return cap(frag, 120);
            } catch (Exception ignored) {}
        }
        try {
            String host = new java.net.URI(url).getHost();
            return host == null || host.isEmpty() ? url : host;
        } catch (Exception e) {
            return url;
        }
    }

    /** Apply response headers (keys case-insensitive). Unknown headers ignored. */
    private static String cap(String v, int max) {
        return v == null ? "" : v.length() > max ? v.substring(0, max) : v;
    }
    public void applyHeaders(Map<String, String> headers) {
        if (headers == null) return;
        Map<String, String> h = new HashMap<>();
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (e.getKey() != null && e.getValue() != null) {
                h.put(e.getKey().toLowerCase(Locale.ROOT).trim(), e.getValue().trim());
            }
        }
        String info = h.get("subscription-userinfo");
        if (info != null) {
            for (String part : info.split(";")) {
                String[] kv = part.trim().split("=", 2);
                if (kv.length != 2) continue;
                long v = parseLong(kv[1].trim());
                if (v < 0) continue; // malformed: keep prior good value
                switch (kv[0].trim().toLowerCase(Locale.ROOT)) {
                    case "upload": uploadBytes = v; break;
                    case "download": downloadBytes = v; break;
                    case "total": totalBytes = v; break;
                    case "expire": expireAtSec = v; break;
                    default: break;
                }
            }
        }
        String t = h.get("profile-title");
        if (t != null && !t.isEmpty())
            title = cap(Profile.sanitizeName(decodeHeaderText(t)), 120);
        // Absent header = keep prior value; only a present header
        // replaces (audit v2.26: omission wiped announce/support).
        String a = h.get("announce");
        if (a != null) announce = cap(
                Profile.sanitizeName(decodeHeaderText(a)), 500);
        String su = h.get("support-url");
        if (su != null) supportUrl = (su.length() <= 500
                && su.startsWith("https://")
                && validateUrl(su).isEmpty()) ? su : "";
        String qp = firstOf(h, "quota-period", "profile-quota-period",
                "subscription-quota-period", "x-quota-period");
        if (qp != null) quotaPeriod = cap(qp, 64);
        String dl = firstOf(h, "device-limit", "x-device-limit", "profile-device-limit");
        if (dl != null) {
            long dlv = parseLong(dl);
            deviceLimit = dlv < 0 ? -1 : (int) Math.min(dlv, 100000);
        }
        String iv = h.get("profile-update-interval");
        if (iv != null) {
            long v = parseLong(iv);
            if (v > 0) updateIntervalHours = v;
        }
    }

    /** Header text may be plain or "base64:...." (common subscription convention). */
    static String decodeHeaderText(String v) {
        String s = v.trim();
        if (s.toLowerCase(Locale.ROOT).startsWith("base64:")) {
            String decoded = Profile.b64DecodeToString(s.substring(7).trim());
            return decoded == null ? s : decoded.trim();
        }
        return s;
    }

    private static String firstOf(Map<String, String> h, String... keys) {
        for (String k : keys) if (h.get(k) != null) return h.get(k);
        return null;
    }

        
    static long parseLong(String s) {
        try { return Long.parseLong(s.trim()); } catch (Exception e) { return -1; }
    }

    /** Auto-refresh due check. Interval: header value, else default 24h;
     *  clamped to [1h, 30d]. Never-updated subscriptions are due. */
    public boolean isDue(long nowMs) {
        if (!autoUpdate) return false;
        if (lastUpdatedAt <= 0) return true;
        long hours = effectiveIntervalHours();
        return nowMs - lastUpdatedAt >= hours * 3600_000L;
    }
    /** User-set interval wins over the panel header, else 24h. */
    public long effectiveIntervalHours() {
        long h = userIntervalHours > 0 ? userIntervalHours
                : updateIntervalHours > 0 ? updateIntervalHours : 24;
        return Math.max(1, Math.min(h, 24 * 30));
    }
    public long nextDueAt(long nowMs) {
        if (!autoUpdate) return -1;
        if (lastUpdatedAt <= 0) return nowMs;
        long hours = effectiveIntervalHours();
        return lastUpdatedAt + hours * 3600_000L;
    }

    // ------------------------------------------------------------ user edit

    public static final String DEFAULT_USER_AGENT = "IcyNG/2.57";

    /** Request headers for fetching: default/custom UA plus user
     *  headers. CRLF/header-injection and hop-by-hop headers are
     *  refused, never sent. Pure/JVM-tested; the fetcher applies
     *  exactly this map. */
    public LinkedHashMap<String, String> requestHeaders() {
        LinkedHashMap<String, String> out = new LinkedHashMap<>();
        String ua = userAgent == null ? "" : userAgent.trim();
        out.put("User-Agent", isSafeHeaderValue(ua) && !ua.isEmpty()
                ? cap(ua, 256) : DEFAULT_USER_AGENT);
        out.put("Accept", "text/plain, */*");
        if (customHeaders != null) {
            for (Map.Entry<String, String> e : customHeaders.entrySet()) {
                String k = e.getKey() == null ? "" : e.getKey().trim();
                String v = e.getValue() == null ? "" : e.getValue().trim();
                if (!isSafeHeaderName(k) || !isSafeHeaderValue(v)) continue;
                String lk = k.toLowerCase(Locale.ROOT);
                if (lk.equals("host") || lk.equals("content-length")
                        || lk.equals("connection")
                        || lk.equals("transfer-encoding")) continue;
                out.put(k, cap(v, 1024));
            }
        }
        return out;
    }

    /** Headers safe to forward across a redirect hop: same
     *  origin keeps all; cross-origin keeps only UA/Accept so a
     *  redirecting panel cannot harvest credential headers
     *  (audit v2.50). Pure/JVM-tested. */
    public static LinkedHashMap<String, String> headersForHop(
            java.util.Map<String, String> headers,
            String fromUrl, String toUrl) {
        LinkedHashMap<String, String> out = new LinkedHashMap<>();
        boolean same = sameOrigin(fromUrl, toUrl);
        for (java.util.Map.Entry<String, String> e
                : headers.entrySet()) {
            String lk = e.getKey().toLowerCase(Locale.ROOT);
            if (same || lk.equals("user-agent")
                    || lk.equals("accept")) {
                out.put(e.getKey(), e.getValue());
            }
        }
        return out;
    }
    static boolean sameOrigin(String a, String b) {
        try {
            java.net.URI x = new java.net.URI(a);
            java.net.URI y = new java.net.URI(b);
            int px = x.getPort() > 0 ? x.getPort()
                    : ("https".equalsIgnoreCase(x.getScheme()) ? 443 : 80);
            int py = y.getPort() > 0 ? y.getPort()
                    : ("https".equalsIgnoreCase(y.getScheme()) ? 443 : 80);
            return x.getScheme() != null
                    && x.getScheme().equalsIgnoreCase(y.getScheme())
                    && x.getHost() != null
                    && x.getHost().equalsIgnoreCase(y.getHost())
                    && px == py;
        } catch (Exception e) { return false; }
    }

    static boolean isSafeHeaderName(String k) {
        return k != null && k.matches("[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}");
    }
    static boolean isSafeHeaderValue(String v) {
        if (v == null) return false;
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (c == '\r' || c == '\n' || c == 0) return false;
        }
        return true;
    }

    /** Edit validation codes (empty = valid). URL rule: https, or
     *  http only with the user's explicit allowInsecureHttp. */
    public List<String> validateEdit() {
        List<String> out = new ArrayList<>();
        String urlErr = validateUrl(url, allowInsecureHttp);
        if (!urlErr.isEmpty()) out.add("url:" + urlErr);
        if (overridePort < 0 || overridePort > 65535) {
            out.add("override-port");
        }
        if (overrideAddress != null && !overrideAddress.trim().isEmpty()
                && (overrideAddress.contains(" ")
                || overrideAddress.contains("/")
                || overrideAddress.contains("@"))) {
            out.add("override-address");
        }
        if (userIntervalHours == 0 || userIntervalHours > 24 * 30) {
            out.add("interval");
        }
        if (userAgent != null && !isSafeHeaderValue(userAgent)) {
            out.add("user-agent");
        }
        if (customHeaders != null) {
            for (Map.Entry<String, String> e : customHeaders.entrySet()) {
                if (!isSafeHeaderName(
                        e.getKey() == null ? "" : e.getKey().trim())
                        || !isSafeHeaderValue(e.getValue())) {
                    out.add("header");
                    break;
                }
            }
        }
        return out;
    }

    private static boolean matchesAny(String haystack, String csv) {
        if (csv == null || csv.trim().isEmpty()) return false;
        String h = haystack.toLowerCase(Locale.ROOT);
        for (String kw : csv.split(",")) {
            String k = kw.trim().toLowerCase(Locale.ROOT);
            if (!k.isEmpty() && h.contains(k)) return true;
        }
        return false;
    }

    /** Apply user filter + address/port override + exit proxy to a
     *  freshly fetched body. Override changes only the dial
     *  address/port; SNI/host params stay original so TLS still
     *  validates for the real name. Returns kept profiles. */
    public List<Profile> applyEditToFresh(List<Profile> fresh) {
        List<Profile> out = new ArrayList<>();
        if (fresh == null) return out;
        for (Profile p : fresh) {
            String hay = p.name + " " + p.protocol + " " + p.address
                    + ":" + p.port + " " + p.badge();
            if (filterInclude != null && !filterInclude.trim().isEmpty()
                    && !matchesAny(hay, filterInclude)) continue;
            if (matchesAny(hay, filterExclude)) continue;
            boolean changed = false;
            if (overrideAddress != null
                    && !overrideAddress.trim().isEmpty()
                    && !overrideAddress.trim().equals(p.address)) {
                p.address = overrideAddress.trim();
                changed = true;
            }
            if (overridePort > 0 && overridePort != p.port) {
                p.port = overridePort;
                changed = true;
            }
            if (exitProxyId != null && !exitProxyId.trim().isEmpty()
                    && ("aether".equals(p.protocol)
                    || "psiphon".equals(p.protocol))
                    && p.paramAny("exit_node", "exitNode").isEmpty()) {
                p.params.put("exit_node", exitProxyId.trim());
                changed = true;
            }
            if (changed) {
                p.rawLink = "";
                p.rawLink = p.toLink();
                p.refreshId();
            }
            out.add(p);
        }
        return out;
    }

    // ------------------------------------------------------------ merge logic

    public static final class MergeResult {
        public final List<Profile> profiles = new ArrayList<>();
        public int added = 0, removed = 0, kept = 0, duplicates = 0, capped = 0;
        /** Fresh body was non-empty but the user filter removed
         *  everything: owned profiles were kept, not deleted. */
        public boolean filterEmptied = false;
        public String selectedId = "";
    }

    /**
     * Merge a refreshed subscription body into the current profile list.
     * Rules:
     *  - manual profiles (subscriptionId empty / manual flag) always kept;
     *  - profiles of other subscriptions always kept;
     *  - selected profile of this subscription always kept, even if it
     *    vanished from the new body;
     *  - surviving profiles keep their measured ping and adopt the
     *    fresh name/link;
     *  - duplicates inside the new body (same canonical id) collapse.
     */
    public static MergeResult merge(List<Profile> current, Subscription sub,
                                    List<Profile> fresh, String selectedId) {
        return merge(current, sub, fresh, selectedId, false);
    }

    /** keepMissing: the fresh body was truncated at the profile cap,
     *  so owned profiles absent from it may still exist upstream;
     *  deleting them would be destructive truncation. Keep them. */
    public static MergeResult merge(List<Profile> current, Subscription sub,
                                    List<Profile> fresh, String selectedId,
                                    boolean keepMissing) {
        Health.PING_EPOCH.incrementAndGet(); // refresh clears ping
        int freshBeforeFilter = fresh == null ? 0 : fresh.size();
        fresh = sub.applyEditToFresh(fresh);
        // A mistyped include-filter emptying a valid body must
        // not delete every owned profile (audit v2.56): keep
        // them and flag it so the UI can warn honestly.
        boolean filterEmptied = freshBeforeFilter > 0
                && fresh.isEmpty();
        if (filterEmptied) keepMissing = true;
        MergeResult r = new MergeResult();
        r.filterEmptied = filterEmptied;
        r.selectedId = selectedId == null ? "" : selectedId;
        Map<String, Profile> freshById = new LinkedHashMap<>();
        for (Profile p : fresh) {
            p.subscriptionId = sub.id;
            p.subscription = sub.url;
            p.manual = false;
            if (freshById.put(p.id, p) != null) r.duplicates++;
        }
        Set<String> seen = new HashSet<>();
        for (Profile old : current) {
            boolean owned = sub.id.equals(old.subscriptionId)
                    || (old.subscriptionId.isEmpty() && sub.url.equals(old.subscription));
            if (!owned) {
                if (seen.add(old.id)) { r.profiles.add(old); r.kept++; }
                continue;
            }
            Profile replacement = freshById.remove(old.id);
            if (replacement != null) {
                replacement.manual = old.manual;
                // A user rename (userName flag, audit v2.40) wins
                // over the upstream name on every refresh.
                if ("1".equals(old.param("userName"))) {
                    replacement.name = old.name;
                    replacement.params.put("userName", "1");
                }
                // Subscription refresh clears ping (owner, same
                // rule as free configs): no ping shown until a
                // fresh real test.
                replacement.pingMs = -2;
                replacement.tcpPingMs = -2;
                replacement.lastPingKind = "";
                if (seen.add(replacement.id)) { r.profiles.add(replacement); r.kept++; }
            } else if (keepMissing || old.id.equals(r.selectedId) || old.manual) {
                old.pingMs = -2; old.tcpPingMs = -2; old.lastPingKind = "";
                if (seen.add(old.id)) { r.profiles.add(old); r.kept++; }
            } else {
                r.removed++;
            }
        }
        for (Profile p : freshById.values()) {
            if (!seen.add(p.id)) { r.duplicates++; continue; }
            if (r.profiles.size() >= StoreData.MAX_PROFILES) {
                r.capped++; // explicit, never silent drop on restart
                continue;
            }
            r.profiles.add(p); r.added++;
        }
        // Selected must still exist; if it somehow vanished, pick first.
        boolean selAlive = false;
        for (Profile p : r.profiles) if (p.id.equals(r.selectedId)) selAlive = true;
        if (!selAlive) r.selectedId = r.profiles.isEmpty() ? "" : r.profiles.get(0).id;
        return r;
    }

    /** Add manually imported profiles without duplicating existing ids.
     *  Returns how many were actually added. Existing entries keep flags. */
    public static int addManual(List<Profile> current, List<Profile> incoming) {
        Set<String> ids = new HashSet<>();
        for (Profile p : current) ids.add(p.id);
        int added = 0;
        for (Profile p : incoming) {
            if (current.size() >= StoreData.MAX_PROFILES) break;
            if (ids.add(p.id)) {
                p.manual = true;
                if (p.subscriptionId == null) p.subscriptionId = "";
                current.add(p);
                added++;
            }
        }
        return added;
    }

    /** Replace an edited profile in place (audit v2.53).
     *  Returns 1 replaced, 0 existing gone (deleted while the
     *  editor was open: never resurrect), -1 the edited identity
     *  already exists as a different profile (duplicate id). */
    public static int replaceEdited(List<Profile> current,
            String existingId, Profile saved) {
        if (current == null || saved == null || existingId == null)
            return 0;
        int at = -1;
        for (int i = 0; i < current.size(); i++) {
            Profile pr = current.get(i);
            if (pr.id.equals(existingId)) {
                if (at >= 0) return -1; // pre-existing duplicate
                at = i;
            } else if (pr.id.equals(saved.id)) return -1;
        }
        if (at < 0) return 0;
        current.set(at, saved);
        return 1;
    }

    /** Dedupe by canonical id, keeping manual > first occurrence. */
    public static List<Profile> dedupe(List<Profile> in) {
        Map<String, Profile> byId = new LinkedHashMap<>();
        for (Profile p : in) {
            Profile old = byId.get(p.id);
            if (old == null) { byId.put(p.id, p); continue; }
            int scoreNew = p.manual ? 1 : 0;
            int scoreOld = old.manual ? 1 : 0;
            if (scoreNew > scoreOld) byId.put(p.id, p);
        }
        return new ArrayList<>(byId.values());
    }

    /** Cleanup candidates: unselected, non-manual profiles whose
     *  subscription no longer exists, plus exact duplicates. Pure preview;
     *  caller confirms before deleting. */
    public static List<Profile> cleanupCandidates(List<Profile> profiles,
                                                  List<Subscription> subs,
                                                  String selectedId) {
        Set<String> subIds = new HashSet<>();
        for (Subscription s : subs) subIds.add(s.id);
        Set<String> seen = new HashSet<>();
        List<Profile> out = new ArrayList<>();
        for (Profile p : profiles) {
            boolean dup = !seen.add(p.id);
            boolean orphan = !p.manual && !p.subscriptionId.isEmpty()
                    && !subIds.contains(p.subscriptionId);
            if ((dup || orphan) && !p.id.equals(selectedId)) out.add(p);
        }
        return out;
    }

    // ------------------------------------------------------------ fetch caps

    public static final int MAX_BODY_BYTES = 2 * 1024 * 1024;
    public static final int MAX_PROFILES_PER_SUB = 500;
    public static final int MAX_REDIRECTS = 5;

    /** Validate a subscription URL before fetching. Returns error code or "". */
    public static String validateUrl(String url) {
        return validateUrl(url, false);
    }

    /** allowInsecureHttp is the user's explicit per-subscription
     *  opt-in; private/loopback hosts stay refused either way. */
    public static String validateUrl(String url,
                                     boolean allowInsecureHttp) {
        if (url == null || url.trim().isEmpty()) return "empty";
        try {
            java.net.URI u = new java.net.URI(url.trim());
            String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
            if (!scheme.equals("https")
                    && !(allowInsecureHttp && scheme.equals("http"))) {
                return "https-required";
            }
            if (u.getHost() == null || u.getHost().isEmpty()) return "bad-host";
            // Userinfo was validated then silently dropped at fetch
            // (audit v2.45): refuse it explicitly instead of
            // fetching without the credentials the user supplied.
            if (u.getUserInfo() != null && !u.getUserInfo().isEmpty())
                return "userinfo-unsupported";
            // A subscription (incl. one arriving via imported
            // backup, auto-fetched on schedule) must not reach
            // LAN/loopback services (SSRF, audit v2.29). Literal
            // private hosts in every spelling are refused here;
            // DNS rebinding via public names is refused at fetch
            // time by resolving once, checking every answer with
            // resolvedAddressesAllowed, and dialing that pinned
            // address (SubscriptionFetcher).
            if (privateLiteralHost(u.getHost())) return "private-host";
            return "";
        } catch (Exception e) {
            return "bad-url";
        }
    }

    /** Private/loopback literal host: dotted, mapped, integer
     *  (2130706433 = 127.0.0.1) and localhost spellings. */
    static boolean privateLiteralHost(String host) {
        return Routing.privateLiteralHost(host);
    }

    /** True only for a globally routable unicast address:
     *  private/loopback/link-local/CGNAT (Routing.isPrivateIp)
     *  plus multicast, documentation, benchmarking and reserved
     *  ranges a rebinding answer must never dial. */
    public static boolean isPublicResolvedAddress(String ip) {
        if (ip == null || ip.trim().isEmpty()) return false;
        String v = ip.trim().toLowerCase(Locale.ROOT).split("%")[0];
        if (Routing.isPrivateIp(v)) return false;
        long v4 = Routing.ipv4ToLong(v);
        if (v4 >= 0) {
            return !Routing.cidrMatches("192.0.0.0/24", v)
                    && !Routing.cidrMatches("192.0.2.0/24", v)
                    && !Routing.cidrMatches("198.51.100.0/24", v)
                    && !Routing.cidrMatches("203.0.113.0/24", v)
                    && !Routing.cidrMatches("198.18.0.0/15", v)
                    && !Routing.cidrMatches("224.0.0.0/4", v)
                    && !Routing.cidrMatches("240.0.0.0/4", v);
        }
        int[] g = Routing.expandIpv6(v);
        if (g == null) return false;
        if ((g[0] & 0xff00) == 0xff00) return false; // multicast
        if (g[0] == 0x2001 && g[1] == 0x0db8) return false; // doc
        if (g[0] == 0x0100 && g[1] == 0 && g[2] == 0 && g[3] == 0) {
            return false; // 100::/64 discard-only
        }
        return true;
    }

    /** DNS-rebinding gate: EVERY resolved address must be
     *  public. One private answer among public ones refuses the
     *  fetch, because the dialer could pick that answer. */
    public static boolean resolvedAddressesAllowed(List<String> ips) {
        if (ips == null || ips.isEmpty()) return false;
        for (String ip : ips) {
            if (!isPublicResolvedAddress(ip)) return false;
        }
        return true;
    }

    /** Cap a parsed profile list; returns truncated copy. */
    public static List<Profile> capProfiles(List<Profile> in) {
        if (in.size() <= MAX_PROFILES_PER_SUB) return in;
        return new ArrayList<>(in.subList(0, MAX_PROFILES_PER_SUB));
    }

    static String b64(String s) {
        return B64.encode(s.getBytes(StandardCharsets.UTF_8));
    }
}
