package com.ali.icyng;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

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
public final class FreeConfigs {
    private FreeConfigs() {}

    /** One verified free-config source. Only sources checked for
     *  activity, update cadence and license are listed here
     *  (checked 2026-12-27; see docs/FREE-SOURCES.md). */
    public static final class Source {
        public final String id, name, page, url, license, updateNote;
        public final boolean defaultEnabled;
        Source(String id, String name, String page, String url,
               String license, String updateNote, boolean def) {
            this.id = id; this.name = name; this.page = page;
            this.url = url; this.license = license;
            this.updateNote = updateNote; this.defaultEnabled = def;
        }
        public String label() { return "free:" + id; }
    }

    public static final Source[] SOURCES = {
        new Source("patterniha", "Patterniha Free-Configs",
                "https://github.com/patterniha/Free-Configs",
                "https://raw.githubusercontent.com/patterniha/Free-Configs"
                        + "/main/configs.txt#Patterniha-F",
                "MIT", "24h", true),
        new Source("barryfar", "barry-far V2ray-config",
                "https://github.com/barry-far/V2ray-config",
                "https://raw.githubusercontent.com/barry-far/V2ray-config"
                        + "/main/Sub1.txt",
                "MIT", "15min", false),
        new Source("psg", "itsyebekhe PSG",
                "https://github.com/itsyebekhe/PSG",
                "https://raw.githubusercontent.com/itsyebekhe/PSG"
                        + "/main/subscriptions/xray/mix",
                "MIT", "6h", false),
    };

    public static Source sourceById(String id) {
        for (Source src : SOURCES) if (src.id.equals(id)) return src;
        return SOURCES[0];
    }

    /** Enabled source ids from the stored csv; default = Patterniha. */
    public static java.util.List<Source> enabledSources(String csv) {
        java.util.List<Source> out = new ArrayList<>();
        if (csv != null && csv.trim().equals("off")) return out; // fully off
        if (csv == null || csv.trim().isEmpty()) {
            for (Source src : SOURCES) if (src.defaultEnabled) out.add(src);
            return out;
        }
        java.util.Set<String> ids = new HashSet<>();
        for (String part : csv.split(",")) ids.add(part.trim());
        for (Source src : SOURCES) if (ids.contains(src.id)) out.add(src);
        // Unknown ids = no source, never silently the default
        // (audit v2.30): an explicit choice must not fetch from a
        // source the user did not pick.
        return out;
    }

    public static String enabledCsv(java.util.List<Source> enabled) {
        if (enabled == null || enabled.isEmpty()) return "off";
        StringBuilder sb = new StringBuilder();
        for (Source src : enabled) {
            if (sb.length() > 0) sb.append(',');
            sb.append(src.id);
        }
        return sb.toString();
    }

    /** Display name for a provenance label ("free:<id>"). */
    public static String sourceNameForLabel(String label) {
        if (label != null && label.startsWith("free:")) {
            String id = label.substring(5).trim();
            for (Source src : SOURCES)
                if (src.id.equals(id)) return src.name;
            return label; // unknown source: never mislabel
        }
        return label == null ? "" : label;
    }

    /** Default source (back-compat constants). */
    public static final String SOURCE_PAGE = SOURCES[0].page;
    public static final String SOURCE_URL = SOURCES[0].url;
    public static final String SOURCE_LABEL = SOURCES[0].label();
    /** Periodic refresh cadence: once a day, matching upstream. */
    public static final long REFRESH_INTERVAL_MS = 24L * 3600_000L;

    /** One real ping measurement for one profile; -1 = no answer. */
    public interface PingFn { long ping(Profile p); }
    /** Receives each finished result in test order (live sort). */
    public interface PingResult { void onResult(Profile p, long ms); }

    /**
     * Sequential free-config ping (owner: one by one, never all at
     * once). Exactly one measurement runs at a time; cancellation is
     * checked before each profile and again after it, so a result
     * that lands after cancel is discarded and no next profile is
     * started. Untested profiles are never reported as -1.
     * Returns how many results were delivered.
     */
    public static int testSequentially(List<Profile> profiles, PingFn fn,
            java.util.function.BooleanSupplier cancelled,
            PingResult result) {
        if (profiles == null || fn == null) return 0;
        int delivered = 0;
        for (Profile p : profiles) {
            if (p == null) continue;
            if (cancelled != null && cancelled.getAsBoolean()) break;
            long ms;
            try { ms = fn.ping(p); }
            catch (Throwable e) { ms = -1; }
            if (cancelled != null && cancelled.getAsBoolean()) break;
            if (result != null) result.onResult(p, ms >= 0 ? ms : -1L);
            delivered++;
        }
        return delivered;
    }
    /** Hard cap so a hostile/huge list cannot flood the cache. */
    public static final int MAX_FREE_PROFILES = 500;

    /** Due when never fetched or the last fetch is >= 24h old. */
    public static boolean isDue(long lastUpdatedAt, long nowMs) {
        if (lastUpdatedAt <= 0) return true;
        return nowMs - lastUpdatedAt >= REFRESH_INTERVAL_MS;
    }

    public static long nextDueAt(long lastUpdatedAt, long nowMs) {
        if (lastUpdatedAt <= 0) return nowMs;
        return lastUpdatedAt + REFRESH_INTERVAL_MS;
    }

    /**
     * Parse a fetched body into the free cache list: comment/header
     * lines (starting with '#') and anything unparseable are skipped
     * by the shared import parser, duplicates collapse by canonical
     * id, and the list is capped. Cached entries are marked
     * non-manual with no owning subscription, so they can never be
     * mistaken for the user's own configs.
     */
    public static List<Profile> parseBody(String body) {
        return parseBody(body, SOURCES[0]);
    }

    public static List<Profile> parseBody(String body, Source source) {
        List<Profile> found = Profile.parseImport(
                Profile.decodeSubscription(body == null ? "" : body));
        return normalize(found, source);
    }

    /** Dedupe + cap + provenance marking for a parsed free list. */
    public static List<Profile> normalize(List<Profile> found) {
        return normalize(found, SOURCES[0]);
    }

    public static List<Profile> normalize(List<Profile> found, Source source) {
        Map<String, Profile> byId = new LinkedHashMap<>();
        if (found != null) {
            for (Profile p : found) {
                if (p == null || p.id == null || p.id.isEmpty()) continue;
                p.manual = false;
                p.subscriptionId = "";
                p.subscription = source.label();
                byId.putIfAbsent(p.id, p);
                if (byId.size() >= MAX_FREE_PROFILES) break;
            }
        }
        return new ArrayList<>(byId.values());
    }

    /**
     * Replace the cache with a fresh list while keeping the ping
     * results already measured for configs that survived, so a
     * refresh does not wipe the user's test results.
     */
    public static List<Profile> mergeCache(List<Profile> oldCache,
                                           List<Profile> fresh) {
        Health.PING_EPOCH.incrementAndGet(); // refresh clears ping
        Map<String, Profile> oldById = new HashMap<>();
        if (oldCache != null) {
            for (Profile p : oldCache) oldById.put(p.id, p);
        }
        // Fresh entries already carry their source label; dedupe
        // across sources by canonical id, first source wins and the
        // other sources are recorded in params for display.
        List<Profile> out = new ArrayList<>();
        Map<String, Profile> seen = new LinkedHashMap<>();
        if (fresh != null) {
            // Round-robin across sources so the first source cannot
            // fill the whole cap and starve later sources (audit).
            java.util.Map<String, java.util.Deque<Profile>> bySrc =
                    new LinkedHashMap<>();
            for (Profile p : fresh) {
                if (p == null) continue;
                bySrc.computeIfAbsent(
                        p.subscription == null ? "" : p.subscription,
                        k -> new java.util.ArrayDeque<>()).add(p);
            }
            List<Profile> interleaved = new ArrayList<>();
            boolean more = true;
            while (more) {
                more = false;
                for (java.util.Deque<Profile> q : bySrc.values()) {
                    Profile p = q.poll();
                    if (p != null) { interleaved.add(p); more = true; }
                }
            }
            for (Profile p : interleaved) {
                if (p == null || p.id == null || p.id.isEmpty()) continue;
                Profile first = seen.get(p.id);
                if (first == null) {
                    seen.put(p.id, p);
                    out.add(p);
                    if (out.size() >= MAX_FREE_PROFILES) break;
                } else if (!first.subscription.equals(p.subscription)) {
                    String extra = first.param("freeAlsoIn");
                    String name = sourceNameForLabel(p.subscription);
                    if (!extra.contains(name)) {
                        first.params.put("freeAlsoIn",
                                extra.isEmpty() ? name : extra + ", " + name);
                    }
                }
            }
        }
        // Refresh clears every ping (owner): no ping is shown
        // after a refresh until the user runs a fresh real
        // one-by-one test, which live-sorts as results land.
        // Kept entries from a failed source are cleared too.
        for (Profile p : out) {
            p.pingMs = -2;
            p.tcpPingMs = -2;
            p.lastPingKind = "";
        }
        return out;
    }

    public static final class AddResult {
        public int added = 0;
        public int duplicates = 0;
        public int capped = 0;
    }

    /**
     * Add user-chosen free configs to the main list. Only ever called
     * from an explicit user action. Dedupe by canonical id against
     * the main list and within the chosen set; added copies become
     * manual (they survive subscription refreshes and cache
     * refreshes) and keep their measured ping + provenance label.
     * The cache entries themselves are not mutated.
     */
    public static AddResult addChosen(List<Profile> mainList,
                                      List<Profile> chosen) {
        AddResult r = new AddResult();
        Set<String> ids = new HashSet<>();
        for (Profile p : mainList) ids.add(p.id);
        if (chosen == null) return r;
        for (Profile p : chosen) {
            if (p == null) continue;
            if (mainList.size() >= StoreData.MAX_PROFILES) {
                r.capped++; continue;
            }
            if (!ids.add(p.id)) { r.duplicates++; continue; }
            Profile copy = copyOf(p);
            copy.manual = true;
            copy.subscriptionId = "";
            copy.subscription = p.subscription == null
                    || p.subscription.isEmpty()
                    ? SOURCE_LABEL : p.subscription;
            mainList.add(copy);
            r.added++;
        }
        return r;
    }

    /** Deep-enough copy: params map is copied, scalars are values. */
    public static Profile copyOf(Profile p) {
        Profile c = new Profile();
        c.id = p.id;
        c.name = p.name;
        c.protocol = p.protocol;
        c.address = p.address;
        c.port = p.port;
        c.credential = p.credential;
        c.rawLink = p.rawLink;
        c.subscription = p.subscription;
        c.subscriptionId = p.subscriptionId;
        c.manual = p.manual;
        c.pingMs = p.pingMs;
        c.tcpPingMs = p.tcpPingMs;
        c.lastPingKind = p.lastPingKind;
        c.params.putAll(p.params);
        return c;
    }

    /** Ids of free configs already present in the main list. */
    public static Set<String> alreadyAddedIds(List<Profile> mainList) {
        Set<String> ids = new HashSet<>();
        if (mainList != null) for (Profile p : mainList) ids.add(p.id);
        return ids;
    }
}
