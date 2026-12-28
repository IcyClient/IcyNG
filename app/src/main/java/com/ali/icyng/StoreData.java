package com.ali.icyng;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * v2 store schema codec + v1.1 migration (pure Java, JVM-testable).
 * The JSON produced here is what Store encrypts with a Keystore key;
 * this class itself does no crypto and no Android calls.
 *
 * Schema v2 blob:
 * {version:2, profiles:[{link,name,sub,subId,manual,ping}],
 *  subscriptions:[{...}], rules:[{...}], perApp:{mode,packages}}
 * Legacy keys (pinned/protected/hwid/lanPass) in old blobs are ignored
 * on decode and dropped on the next encode (migration reset).
 */
public final class StoreData {
    /** Single source of truth for decode caps. Import/merge paths
     *  enforce the same caps explicitly instead of silently
     *  dropping profiles on the next restart (audit v2.29). */
    public static final int MAX_PROFILES = 2000;
    public static final int MAX_SUBSCRIPTIONS = 200;
    public static final int MAX_RULES = 500;
    public static final int MAX_FREE = 1000;
    private StoreData() {}

    public static class Data {
        public List<Profile> profiles = new ArrayList<>();
        public final List<Subscription> subscriptions = new ArrayList<>();
        public final List<Routing.Rule> rules = new ArrayList<>();
        public Routing.PerApp perApp = new Routing.PerApp();
        public String selectedId = "";
        /** Free-config discovery cache: SEPARATE from profiles; only
         *  user-chosen entries ever move into profiles. */
        public List<Profile> freeProfiles = new ArrayList<>();
        public long freeUpdatedAt = 0;
        /** Records dropped as invalid on decode (never silent). */
        public int droppedRecords = 0;
        /** Blob schema newer than this build: decode refuses to
         *  downgrade it; caller must preserve the raw blob. */
        public boolean futureVersion = false;
        public String freeLastError = "";
        /** Section presence on decode (backup import must not wipe
         *  rules/per-app/free cache a backup never contained). */
        public boolean hasRules = false;
        public boolean hasPerApp = false;
        public boolean hasFree = false;
        /** App settings snapshot (backup only; typed "t:value"). */
        public java.util.Map<String, String> settings =
                new java.util.LinkedHashMap<>();
        /** Deep copy: the store cache hands out copies only, so a
         *  caller mutating its copy can never rewrite what another
         *  screen/service sees or what a failed save left behind. */
        public Data copy() {
            Data c = new Data();
            for (Profile p : profiles) if (p != null) c.profiles.add(p.copy());
            for (Subscription s : subscriptions) {
                if (s != null) c.subscriptions.add(copySub(s));
            }
            for (Routing.Rule r : rules) {
                if (r != null) c.rules.add(Routing.Rule.fromMap(r.toMap()));
            }
            c.perApp = perApp == null ? new Routing.PerApp() : perApp.copy();
            c.selectedId = selectedId == null ? "" : selectedId;
            for (Profile p : freeProfiles) if (p != null) c.freeProfiles.add(p.copy());
            c.freeUpdatedAt = freeUpdatedAt;
            c.droppedRecords = droppedRecords;
            c.futureVersion = futureVersion;
            c.freeLastError = freeLastError == null ? "" : freeLastError;
            c.hasRules = hasRules; c.hasPerApp = hasPerApp;
            c.hasFree = hasFree;
            if (settings != null) c.settings.putAll(settings);
            return c;
        }
    }

    static Subscription copySub(Subscription s) {
        return subFromMap(subToMap(s));
    }
    /** Ping encoding clamp: -2 untested, -1 failed, else 0..600000. */
    static long clampPing(long v) {
        if (v == -2 || v == -1) return v;
        if (v < 0) return -2;
        return Math.min(v, 600_000L);
    }

    /** Settings keys a backup may carry/restore (allowlist, audit
     *  v2.23): a supplied backup must never silently enable
     *  allowInsecure, LAN sharing, proxy-only, kill-switch-off,
     *  attacker DNS/update/free-config sources, chain hops or
     *  credentials. Anything not listed is dropped on export AND
     *  import, so proxyPass can never leave in a backup either. */
    private static final java.util.Set<String> BACKUP_SETTINGS =
            new java.util.HashSet<>(java.util.Arrays.asList(
            "appearance", "theme", "themeId", "dynamicColor", "fontFamily",
            "fontSize", "language", "launcherIcon", "notifSpeed",
            "twoColumn", "serverGroupMode", "allGroupTab", "autoSort",
            "autoDeleteInvalid", "deleteConfirm", "favoriteIds",
            "firstRunGuideSeen", "iranBypass", "blockAds", "blockAdult", "blockQuic",
            "lanBypass", "ipv6", "preferIpv6", "mtu", "sniffing",
            "sniffingRouteOnly", "domainStrategy", "fakeDns", "localDns",
            "dnsParallel", "dnsServeStale", "localProxy", "socksUdp",
            "observatoryType", "observatoryInterval", "logLevel",
            "balancerStrategy", "autoReconnect", "maxRetries",
            "healthIntervalSec", "concurrentTests", "fragmentEnabled",
            "fragmentPackets", "fragmentLengths", "fragmentDelays",
            "updateIntervalHours", "speedFixV220", "exitIpAuto",
            "updatePrerelease"));

    /** Empty-backup guard shared by paste/file import and apply
     *  (audit v2.53): the file path previously skipped it. */
    public static boolean isEmptyBackup(Data d) {
        return d == null || (d.profiles.isEmpty()
                && d.subscriptions.isEmpty() && d.rules.isEmpty()
                && d.settings.isEmpty()
                && (d.freeProfiles == null || d.freeProfiles.isEmpty())
                // A per-app mode with no packages is still a real
                // setting to restore (audit v2.54).
                && (d.perApp == null
                        || (d.perApp.packages.isEmpty()
                                && Routing.PER_APP_OFF
                                        .equals(d.perApp.mode)
                                && !Routing.PER_APP_DISALLOW
                                        .equals(d.perApp.lastMode))));
    }

    /** Legacy ids mapping to more than one distinct profile
     *  (main or free): remapping would pick a wrong server. */
    public static java.util.Set<String> legacyAmbiguousIds(
            List<Profile> profiles, List<Profile> free) {
        Map<String, String> seen = new LinkedHashMap<>();
        java.util.Set<String> amb = new java.util.HashSet<>();
        List<Profile> all = new ArrayList<>();
        if (profiles != null) all.addAll(profiles);
        if (free != null) all.addAll(free);
        for (Profile pr : all) {
            if (pr == null) continue;
            String k = pr.computeLegacyId();
            String prev = seen.putIfAbsent(k, pr.id);
            if (prev != null && !prev.equals(pr.id)) amb.add(k);
        }
        return amb;
    }

    /** Unambiguous legacy -> canonical map (audit v2.53),
     *  shared by decode and Store pref remap. */
    public static Map<String, String> unambiguousLegacyMap(
            List<Profile> profiles, List<Profile> free) {
        java.util.Set<String> amb =
                legacyAmbiguousIds(profiles, free);
        Map<String, String> map = new LinkedHashMap<>();
        List<Profile> all = new ArrayList<>();
        if (profiles != null) all.addAll(profiles);
        if (free != null) all.addAll(free);
        for (Profile pr : all) {
            if (pr == null) continue;
            String k = pr.computeLegacyId();
            if (!amb.contains(k)) map.putIfAbsent(k, pr.id);
        }
        return map;
    }

    public static boolean backupSettingAllowed(String k) {
        return k != null && BACKUP_SETTINGS.contains(k);
    }

    public static java.util.Map<String, String> filterBackupSettings(
            java.util.Map<String, String> in) {
        java.util.Map<String, String> out = new LinkedHashMap<>();
        if (in != null) {
            for (Map.Entry<String, String> e : in.entrySet()) {
                if (backupSettingAllowed(e.getKey()) && e.getValue() != null)
                    out.put(e.getKey(), e.getValue());
            }
        }
        return out;
    }

    public static String encode(Data d) {
        if (d == null) d = new Data();
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("version", 2L);
        List<Object> profs = new ArrayList<>();
        if (d.profiles != null) {
            for (Profile p : d.profiles) if (p != null) profs.add(profileToMap(p));
        }
        root.put("profiles", profs);
        List<Object> subs = new ArrayList<>();
        for (Subscription s : d.subscriptions) if (s != null) subs.add(subToMap(s));
        root.put("subscriptions", subs);
        List<Object> rules = new ArrayList<>();
        for (Routing.Rule r : d.rules) if (r != null) rules.add(r.toMap());
        root.put("rules", rules);
        root.put("perApp", (d.perApp == null
                ? new Routing.PerApp() : d.perApp).toMap());
        root.put("selectedId", d.selectedId == null ? "" : d.selectedId);
        List<Object> free = new ArrayList<>();
        if (d.freeProfiles != null) {
            for (Profile p : d.freeProfiles) if (p != null) free.add(profileToMap(p));
        }
        root.put("freeProfiles", free);
        root.put("freeUpdatedAt", Math.max(0L, d.freeUpdatedAt));
        root.put("freeLastError", d.freeLastError == null ? "" : d.freeLastError);
        Map<String, Object> settings = new LinkedHashMap<>();
        settings.putAll(filterBackupSettings(d.settings));
        root.put("settings", settings);
        return MiniJson.stringify(root);
    }

    /** True when the blob declares a schema newer than this build.
     *  Such a blob must be preserved, never overwritten by a save. */
    public static boolean isFutureVersion(String json) {
        if (json == null || json.trim().isEmpty()) return false;
        try {
            return MiniJson.lng(MiniJson.parseObject(json), "version", 2) > 2;
        } catch (Exception e) { return false; }
    }

    @SuppressWarnings("unchecked")
    /** True when the blob is present but not a usable v2 store blob:
     *  unparseable, oversize, or parseable-but-wrong-shape (audit
     *  v2.23: wrong-shape decoded to empty and the next save then
     *  overwrote it with no corrupt copy preserved). */
    public static boolean isCorrupt(String json) {
        if (json == null || json.trim().isEmpty()) return false;
        if (json.length() > 16 * 1024 * 1024) return true;
        Map<String, Object> root;
        try { root = MiniJson.parseObject(json); }
        catch (Exception e) { return true; }
        if (!(root.get("profiles") instanceof List)) return true;
        for (String k : new String[]{"subscriptions", "rules",
                "freeProfiles"}) {
            Object v = root.get(k);
            if (v != null && !(v instanceof List)) return true;
        }
        // Wrong-shape perApp/settings silently decoded to off/empty
        // and the next save overwrote the user's choice (v2.26).
        Object pa = root.get("perApp");
        if (pa != null && !(pa instanceof Map)) return true;
        if (pa instanceof Map) {
            Object pkgs = ((Map<?, ?>) pa).get("packages");
            if (pkgs != null && !(pkgs instanceof List)) return true;
        }
        Object st = root.get("settings");
        if (st != null && !(st instanceof Map)) return true;
        for (String k : new String[]{"profiles", "subscriptions",
                "rules", "freeProfiles"}) {
            Object v = root.get(k);
            if (v instanceof List) {
                for (Object o : (List<Object>) v)
                    if (!(o instanceof Map)) return true;
            }
        }
        return false;
    }

    public static Data decode(String json) {
        Data d = new Data();
        if (json == null || json.trim().isEmpty()) return d;
        if (json.length() > 16 * 1024 * 1024) { d.droppedRecords++; return d; }
        Map<String, Object> root;
        try { root = MiniJson.parseObject(json); }
        catch (Exception e) { d.droppedRecords++; return d; }
        long ver = MiniJson.lng(root, "version", 2);
        if (ver > 2) { d.futureVersion = true; return d; }
        Object profs = root.get("profiles");
        if (profs instanceof List) {
            for (Object o : (List<Object>) profs) {
                if (!(o instanceof Map)) { d.droppedRecords++; continue; }
                if (o instanceof Map) {
                    if (d.profiles.size() >= MAX_PROFILES) { d.droppedRecords++; continue; }
                    int[] droppedParams = {0};
                    Profile p = profileFromMap((Map<String, Object>) o, droppedParams);
                    d.droppedRecords += droppedParams[0];
                    if (p == null) { d.droppedRecords++; continue; }
                    boolean dup = false;
                    for (Profile e : d.profiles) if (e.id.equals(p.id)) dup = true;
                    if (dup) { d.droppedRecords++; continue; }
                    d.profiles.add(p);
                }
            }
        }
        d.selectedId = MiniJson.str(root, "selectedId", "");
        Object subs = root.get("subscriptions");
        if (subs instanceof List) {
            for (Object o : (List<Object>) subs) {
                if (!(o instanceof Map)) { d.droppedRecords++; continue; }
                if (d.subscriptions.size() >= MAX_SUBSCRIPTIONS) { d.droppedRecords++; continue; }
                Subscription s = subFromMap((Map<String, Object>) o);
                boolean dup = false;
                for (Subscription e : d.subscriptions) if (e.id.equals(s.id)) dup = true;
                if (dup) { d.droppedRecords++; continue; }
                d.subscriptions.add(s);
            }
        }
        Object rules = root.get("rules");
        d.hasRules = rules instanceof List;
        if (rules instanceof List) {
            for (Object o : (List<Object>) rules) {
                if (!(o instanceof Map)) { d.droppedRecords++; continue; }
                if (d.rules.size() >= MAX_RULES) { d.droppedRecords++; continue; }
                Routing.Rule r = Routing.Rule.fromMap((Map<String, Object>) o);
                d.droppedRecords += r.dropped;
                boolean dup = false;
                for (Routing.Rule e : d.rules) if (e.id.equals(r.id)) dup = true;
                if (dup) { d.droppedRecords++; continue; }
                d.rules.add(r);
            }
        }
        Object free = root.get("freeProfiles");
        d.hasFree = free instanceof List;
        if (free instanceof List) {
            for (Object o : (List<Object>) free) {
                if (!(o instanceof Map)) { d.droppedRecords++; continue; }
                if (o instanceof Map) {
                    if (d.freeProfiles.size() >= MAX_FREE) { d.droppedRecords++; continue; }
                    int[] droppedParams = {0};
                    Profile p = profileFromMap((Map<String, Object>) o, droppedParams);
                    d.droppedRecords += droppedParams[0];
                    if (p == null) { d.droppedRecords++; continue; }
                    boolean dup = false;
                    for (Profile e : d.freeProfiles) if (e.id.equals(p.id)) dup = true;
                    if (dup) { d.droppedRecords++; continue; }
                    d.freeProfiles.add(p);
                }
            }
        }
        long freeAt = MiniJson.lng(root, "freeUpdatedAt", 0);
        // A future/negative timestamp from an old/corrupt blob must
        // not suppress (or force) refresh forever.
        d.freeUpdatedAt = (freeAt < 0
                || freeAt > System.currentTimeMillis() + 86_400_000L)
                ? 0 : freeAt;
        d.freeLastError = MiniJson.str(root, "freeLastError", "");
        if (d.freeLastError.length() > 512) {
            d.freeLastError = d.freeLastError.substring(0, 512);
        }
        Object settingsObj = root.get("settings");
        if (settingsObj instanceof Map) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) settingsObj).entrySet()) {
                if (d.settings.size() >= 300) { d.droppedRecords++; continue; }
                String k = String.valueOf(e.getKey());
                String v = String.valueOf(e.getValue());
                // favoriteIds is a comma list of 25-char ids: the
                // generic 4096 cap silently dropped >~157 favorites
                // on backup import (audit v2.40). Allow the list
                // its own bound and count anything still dropped.
                int cap = "favoriteIds".equals(k) ? 65536 : 4096;
                if (backupSettingAllowed(k) && v.length() <= cap) {
                    d.settings.put(k, v);
                } else if (backupSettingAllowed(k)) {
                    d.droppedRecords++;
                }
            }
        }
        // v2.37 identity migration: stored selected/favorite ids
        // may use the pre-length-prefix formula; map them onto the
        // recomputed ids so selection/favorites survive the update.
        {
            // Ambiguous legacy ids (delimiter collision, audit
            // v2.38) must not remap selection to the wrong server;
            // main profiles win over free-cache duplicates.
            Map<String, String> legacyToNew =
                    unambiguousLegacyMap(d.profiles, d.freeProfiles);
            java.util.Set<String> ambiguous =
                    legacyAmbiguousIds(d.profiles, d.freeProfiles);
            if (legacyToNew.containsKey(d.selectedId))
                d.selectedId = legacyToNew.get(d.selectedId);
            else if (ambiguous.contains(d.selectedId))
                d.selectedId = ""; // never keep a dead/wrong id
            String fav = d.settings.get("favoriteIds");
            if (fav != null && fav.startsWith("s:")) {
                StringBuilder nb = new StringBuilder("s:");
                boolean first = true;
                for (String id : fav.substring(2).split(",")) {
                    if (id.isEmpty()) continue;
                    if (!first) nb.append(',');
                    first = false;
                    if (ambiguous.contains(id)) {
                        // Drop ambiguous favorite instead of
                        // keeping a dead legacy id (v2.53).
                        if (nb.length() > 2
                                && nb.charAt(nb.length() - 1) == ',')
                            nb.setLength(nb.length() - 1);
                        first = nb.length() <= 2;
                        continue;
                    }
                    nb.append(legacyToNew.getOrDefault(id, id));
                }
                d.settings.put("favoriteIds", nb.toString());
            }
        }
        // Split-range direct union from backup (audit v2.38).
        d.droppedRecords += Routing.disableCatchAllUnion(d.rules);
        Object perApp = root.get("perApp");
        d.hasPerApp = perApp instanceof Map;
        if (perApp != null && !(perApp instanceof Map)) d.droppedRecords++;
        if (perApp instanceof Map) {
            d.perApp = Routing.PerApp.fromMap((Map<String, Object>) perApp);
            d.droppedRecords += d.perApp.dropped;
        }
        return d;
    }

    /** Single-profile JSON export (share as JSON; re-importable). */
    public static String profileJson(Profile p) {
        return MiniJson.stringify(profileToMap(p));
    }

    static Map<String, Object> profileToMap(Profile p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("link", Profile.scrubUserAllowFromLink(p.rawLink));
        m.put("name", p.name);
        m.put("sub", p.subscription);
        m.put("subId", p.subscriptionId);
        m.put("manual", p.manual);
        m.put("ping", clampPing(p.pingMs));
        m.put("tcpPing", clampPing(p.tcpPingMs));
        m.put("lastPingKind", p.lastPingKind);
        // Full fields too: JSON-imported profiles have no rawLink and
        // must survive restart/backup (data-loss audit fix).
        m.put("protocol", p.protocol);
        m.put("address", p.address);
        m.put("port", (long) p.port);
        m.put("credential", p.credential);
        Map<String, Object> params = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : p.params.entrySet()) {
            // Transient user consent is never persisted or shared.
            if (Profile.isUserAllowInsecureKey(e.getKey())) continue;
            params.put(e.getKey(), e.getValue());
        }
        m.put("params", params);
        return m;
    }

    static Profile profileFromMap(Map<String, Object> m) {
        return profileFromMap(m, new int[1]);
    }

    static Profile profileFromMap(Map<String, Object> m, int[] dropped) {
        String link = MiniJson.str(m, "link", "");
        // Edited full fields are authoritative; rawLink is only a
        // fallback for legacy records without full fields.
        boolean hasFull = !MiniJson.str(m, "protocol", "").isEmpty()
                && m.get("params") instanceof Map;
        List<Profile> parsed = hasFull
                ? java.util.Collections.emptyList()
                : Profile.parseImport(link);
        Profile p;
        if (!parsed.isEmpty()) {
            p = parsed.get(0);
        } else {
            String proto = MiniJson.str(m, "protocol", "");
            if (proto.isEmpty()) return null;
            p = new Profile();
            p.protocol = proto.trim().toLowerCase(java.util.Locale.ROOT);
            p.address = MiniJson.str(m, "address", "").trim();
            long port = MiniJson.lng(m, "port", 0);
            p.port = (port < 0 || port > 65535) ? 0 : (int) port;
            // A stored record with no usable endpoint (custom full
            // configs excepted) is dropped+counted, not shown as a
            // connectable station that can only fail.
            // Aether/Psiphon legitimately have no address; dropping
            // them on decode deleted the profile after restart
            // (audit v2.30).
            boolean addrless = "custom".equals(p.protocol)
                    || "aether".equals(p.protocol)
                    || "psiphon".equals(p.protocol);
            if (!addrless && (p.address.isEmpty() || p.port == 0))
                return null;
            p.credential = MiniJson.str(m, "credential", "");
            Object params = m.get("params");
            if (params instanceof Map) {
                for (Map.Entry<?, ?> e : ((Map<?, ?>) params).entrySet()) {
                    if (e.getKey() instanceof String
                            && e.getValue() instanceof String
                            && p.params.size() < 128
                            && !Profile.isUserAllowInsecureKey(
                                    (String) e.getKey())
                            && ((String) e.getKey()).length() <= 128
                            && ((String) e.getValue()).length()
                                    <= ("rawConfig".equals(e.getKey())
                                            ? 1048576 : 65536))
                        p.params.put((String) e.getKey(),
                                (String) e.getValue());
                    else if (!(e.getKey() instanceof String)
                            || !Profile.isUserAllowInsecureKey(
                                    (String) e.getKey()))
                        dropped[0]++; // truncated param: never silent
                }
            }
            // Preserve the stored share link: toLink() only
            // synthesizes aether/psiphon, so overwriting here
            // destroyed share/QR/copy after restart (v2.35).
            p.rawLink = link.isEmpty() ? p.toLink()
                    : Profile.scrubUserAllowFromLink(link);
            p.refreshId();
            // Stale stored link (fields edited/forged in backup)
            // must not share the old credential (audit v2.38):
            // if the link parses to a different identity than the
            // authoritative fields, regenerate from fields.
            if (!link.isEmpty()) {
                List<Profile> lp = Profile.parseImport(link);
                if (!lp.isEmpty() && !lp.get(0).id.equals(p.id)) {
                    String gen = "";
                    String savedRaw = p.rawLink;
                    p.rawLink = "";
                    try { gen = p.toLink(); } catch (Exception ignored) {}
                    if (gen.isEmpty()) p.rawLink = savedRaw;
                    if (!gen.isEmpty()) p.rawLink = gen;
                }
            }
        }
        String name = Profile.sanitizeName(MiniJson.str(m, "name", ""));
        if (!name.isEmpty()) p.name = name;
        p.subscription = MiniJson.str(m, "sub", "");
        p.subscriptionId = MiniJson.str(m, "subId", "");
        p.manual = MiniJson.bool(m, "manual", p.subscriptionId.isEmpty());
        p.pingMs = clampPing(MiniJson.lng(m, "ping", -2));
        p.tcpPingMs = clampPing(MiniJson.lng(m, "tcpPing", -2));
        String kind = MiniJson.str(m, "lastPingKind", "");
        p.lastPingKind = ("tcp".equals(kind) || "real".equals(kind)) ? kind : "";
        if (p.stripUserAllowInsecure()) p.refreshId();
        return p;
    }

    static String capStr(String v, int max) {
        if (v == null) return "";
        return v.length() > max ? v.substring(0, max) : v;
    }

    static Map<String, Object> subToMap(Subscription s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.id); m.put("url", s.url); m.put("title", s.title);
        m.put("announce", s.announce); m.put("supportUrl", s.supportUrl);
        m.put("upload", s.uploadBytes); m.put("download", s.downloadBytes);
        m.put("total", s.totalBytes); m.put("expire", s.expireAtSec);
        m.put("intervalHours", s.updateIntervalHours);
        m.put("lastUpdatedAt", s.lastUpdatedAt);
        m.put("autoUpdate", s.autoUpdate);
        m.put("lastError", s.lastError);
        m.put("quotaPeriod", s.quotaPeriod);
        m.put("deviceLimit", (long) s.deviceLimit);
        // User edit fields persist (v2.43): edited name/settings
        // must survive restart and refresh.
        m.put("userTitle", s.userTitle);
        m.put("userAgent", s.userAgent);
        m.put("customHeaders", new LinkedHashMap<>(s.customHeaders));
        m.put("filterInclude", s.filterInclude);
        m.put("filterExclude", s.filterExclude);
        m.put("overrideAddress", s.overrideAddress);
        m.put("overridePort", (long) s.overridePort);
        m.put("userIntervalHours", s.userIntervalHours);
        m.put("allowInsecureHttp", s.allowInsecureHttp);
        m.put("fetchProxyId", s.fetchProxyId);
        m.put("exitProxyId", s.exitProxyId);
        return m;
    }

    static Subscription subFromMap(Map<String, Object> m) {
        Subscription s = new Subscription();
        s.url = MiniJson.str(m, "url", "");
        // Stable id (v2.43): an edited subscription keeps its id
        // across URL change/restart so its profiles stay owned.
        // Only the canonical s+16hex shape is trusted; decode
        // drops duplicate ids, anything else recomputes.
        String storedId = MiniJson.str(m, "id", "");
        s.id = storedId.matches("s[0-9a-f]{16}")
                ? storedId : Subscription.idForUrl(s.url);
        // Backup decode gets the same sanitize/cap as headers
        // (audit v2.31): bidi titles and private support URLs
        // must not ride in through a backup file.
        String rawTitle = Profile.sanitizeName(MiniJson.str(m, "title", ""));
        s.title = rawTitle.length() > 120
                ? rawTitle.substring(0, 120) : rawTitle;
        String rawAnnounce = Profile.sanitizeName(
                MiniJson.str(m, "announce", ""));
        s.announce = rawAnnounce.length() > 500
                ? rawAnnounce.substring(0, 500) : rawAnnounce;
        String su = MiniJson.str(m, "supportUrl", "");
        s.supportUrl = (su.length() <= 500 && su.startsWith("https://")
                && Subscription.validateUrl(su).isEmpty()) ? su : "";
        s.uploadBytes = MiniJson.lng(m, "upload", -1);
        s.downloadBytes = MiniJson.lng(m, "download", -1);
        s.totalBytes = MiniJson.lng(m, "total", -1);
        s.expireAtSec = MiniJson.lng(m, "expire", -1);
        long interval = MiniJson.lng(m, "intervalHours", -1);
        s.updateIntervalHours = interval < 0 ? -1 : Math.min(interval, 8760L);
        long updated = MiniJson.lng(m, "lastUpdatedAt", 0);
        s.lastUpdatedAt = (updated < 0
                || updated > System.currentTimeMillis() + 86_400_000L)
                ? 0 : updated;
        s.autoUpdate = MiniJson.bool(m, "autoUpdate", true);
        s.lastError = MiniJson.str(m, "lastError", "");
        if (s.lastError.length() > 512) s.lastError = s.lastError.substring(0, 512);
        String qp = MiniJson.str(m, "quotaPeriod", "");
        s.quotaPeriod = qp.length() > 64 ? qp.substring(0, 64) : qp;
        long limit = MiniJson.lng(m, "deviceLimit", -1);
        s.deviceLimit = limit < 0 ? -1 : (int) Math.min(limit, 100000L);
        String ut = Profile.sanitizeName(MiniJson.str(m, "userTitle", ""));
        s.userTitle = ut.length() > 120 ? ut.substring(0, 120) : ut;
        s.userAgent = capStr(MiniJson.str(m, "userAgent", ""), 256);
        Object ch = m.get("customHeaders");
        if (ch instanceof Map) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) ch).entrySet()) {
                if (s.customHeaders.size() >= 32) break;
                String k = capStr(String.valueOf(e.getKey()), 128);
                String v = capStr(String.valueOf(e.getValue()), 1024);
                if (!k.isEmpty()) s.customHeaders.put(k, v);
            }
        }
        s.filterInclude = capStr(MiniJson.str(m, "filterInclude", ""), 512);
        s.filterExclude = capStr(MiniJson.str(m, "filterExclude", ""), 512);
        s.overrideAddress = capStr(MiniJson.str(m, "overrideAddress", ""), 256);
        long op = MiniJson.lng(m, "overridePort", 0);
        s.overridePort = (op < 0 || op > 65535) ? 0 : (int) op;
        long ui = MiniJson.lng(m, "userIntervalHours", -1);
        s.userIntervalHours = ui < 0 ? -1 : Math.min(ui, 8760L);
        s.allowInsecureHttp = MiniJson.bool(m, "allowInsecureHttp", false);
        s.fetchProxyId = capStr(MiniJson.str(m, "fetchProxyId", ""), 128);
        s.exitProxyId = capStr(MiniJson.str(m, "exitProxyId", ""), 128);
        return s;
    }

    /**
     * Migrate v1.1 storage: profiles JSON array [{link,sub,ping}],
     * single subUrl, selected id in the old hashCode-port format.
     * Profiles/settings/selected are preserved; the old selected id is
     * mapped to the new canonical id by recomputing the legacy formula.
     */
    @SuppressWarnings("unchecked")
    public static Data migrateLegacy(String profilesJson, String subUrl, String legacySelectedId) {
        Data d = new Data();
        Subscription sub = null;
        if (subUrl != null && !subUrl.trim().isEmpty()) {
            sub = new Subscription(subUrl.trim());
            d.subscriptions.add(sub);
        }
        Map<String, String> legacyToNew = new LinkedHashMap<>();
        try {
            Object arr = MiniJson.parse(profilesJson == null ? "[]" : profilesJson);
            if (arr instanceof List) {
                for (Object o : (List<Object>) arr) {
                    if (d.profiles.size() >= MAX_PROFILES) { d.droppedRecords++; continue; }
                    if (!(o instanceof Map)) { d.droppedRecords++; continue; }
                    Map<String, Object> m = (Map<String, Object>) o;
                    String link = MiniJson.str(m, "link", "");
                    List<Profile> parsed = Profile.parseImport(link);
                    if (parsed.isEmpty()) { d.droppedRecords++; continue; }
                    Profile p = parsed.get(0);
                    p.subscription = MiniJson.str(m, "sub", "");
                    p.pingMs = clampPing(MiniJson.lng(m, "ping", -2));
                    p.tcpPingMs = clampPing(MiniJson.lng(m, "tcpPing", -2));
                    String kind = MiniJson.str(m, "lastPingKind", "");
                    p.lastPingKind = ("tcp".equals(kind)
                            || "real".equals(kind)) ? kind : "";
                    String legacyName = Profile.sanitizeName(
                            MiniJson.str(m, "name", ""));
                    if (!legacyName.isEmpty()) p.name = legacyName;
                    if (sub != null && p.subscription.equals(sub.url)) {
                        p.subscriptionId = sub.id;
                        p.manual = false;
                        if (p.subscription.isEmpty()) p.subscription = sub.url;
                    } else {
                        p.manual = true;
                    }
                    String legacyId = Integer.toHexString(link.hashCode()) + "-" + p.port;
                    // hashCode collision: ambiguous, never remap
                    // selection to a different server (audit v2.38).
                    String prevLegacy = legacyToNew.putIfAbsent(legacyId, p.id);
                    if (prevLegacy != null && !prevLegacy.equals(p.id))
                        legacyToNew.put(legacyId, "");
                    d.profiles.add(p);
                }
            }
        } catch (Exception ignored) {
            // Corrupt legacy blob: start empty rather than crash; caller
            // keeps the legacy keys if encoding the migration fails.
            d.droppedRecords++;
        }
        int beforeDedupe = d.profiles.size();
        d.profiles = new ArrayList<>(Subscription.dedupe(d.profiles));
        d.droppedRecords += beforeDedupe - d.profiles.size();
        if (legacySelectedId != null
                && !legacyToNew.getOrDefault(legacySelectedId, "").isEmpty()) {
            d.selectedId = legacyToNew.get(legacySelectedId);
        } else if (legacySelectedId == null && !d.profiles.isEmpty()) {
            d.selectedId = d.profiles.get(0).id;
        }
        return d;
    }
}
