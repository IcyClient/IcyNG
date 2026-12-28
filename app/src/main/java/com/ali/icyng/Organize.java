package com.ali.icyng;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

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
public final class Organize {
    private Organize() {}

    // ---------------------------------------------------------------- search

    /**
     * Multi-field search. The query is split on whitespace and EVERY term
     * must match (case-insensitive substring) at least one of: name,
     * protocol, address, address:port, badge, subscription label/URL and
     * subscriptionId. An empty/null query returns a copy of the whole
     * list, in original order.
     */
    public static List<Profile> searchProfiles(List<Profile> list, String query) {
        List<Profile> out = new ArrayList<>();
        if (list == null) return out;
        List<String> terms = new ArrayList<>();
        if (query != null) {
            for (String t : query.trim().toLowerCase(Locale.ROOT).split("\\s+")) {
                if (!t.isEmpty()) terms.add(t);
            }
        }
        for (Profile p : list) {
            if (p == null) continue;
            if (terms.isEmpty() || matchesAll(p, terms)) out.add(p);
        }
        return out;
    }

    private static boolean matchesAll(Profile p, List<String> terms) {
        String[] fields = {
                lower(p.name), lower(p.protocol), lower(p.address),
                lower(p.address) + ":" + p.port, lower(p.badge()),
                lower(p.subscription), lower(p.subscriptionId),
        };
        for (String term : terms) {
            boolean hit = false;
            for (String f : fields) if (f.contains(term)) { hit = true; break; }
            if (!hit) return false;
        }
        return true;
    }

    // ------------------------------------------------------------------ sort

    public static final String SORT_PING = "ping";
    public static final String SORT_NAME = "name";
    public static final String SORT_PROTOCOL = "protocol";

    /**
     * Sort a copy of the list; the input order is left untouched.
     *  - "ping": lowest measured ping first, unmeasured (pingMs &lt; 0)
     *    last, ties by name;
     *  - "name": name A-Z case-insensitive (empty names last), ties by
     *    protocol then address;
     *  - "protocol": protocol A-Z, ties by name.
     * Unknown/null modes keep the original order. Sorting is stable.
     */
    public static List<Profile> sortProfiles(List<Profile> list, String mode) {
        List<Profile> out = new ArrayList<>();
        if (list == null) return out;
        for (Profile p : list) if (p != null) out.add(p);
        String m = mode == null ? "" : mode.trim().toLowerCase(Locale.ROOT);
        Comparator<Profile> byMode;
        switch (m) {
            case SORT_PING:
                // Real-delay and TCPing are different measurements
                // and must never be interleaved as if comparable:
                // real results first (lowest first), then TCP-only
                // results (lowest first), then unmeasured/failed.
                byMode = Comparator
                        .comparingInt((Profile p) -> pingKindRank(p))
                        .thenComparingLong((Profile p) -> bestPing(p))
                        .thenComparing(p -> lower(p.name));
                break;
            case SORT_NAME:
                byMode = Comparator
                        .comparingInt((Profile p) -> p.name == null || p.name.trim().isEmpty() ? 1 : 0)
                        .thenComparing(p -> lower(p.name))
                        .thenComparing(p -> lower(p.protocol))
                        .thenComparing(p -> lower(p.address));
                break;
            case SORT_PROTOCOL:
                byMode = Comparator
                        .comparing((Profile p) -> lower(p.protocol))
                        .thenComparing(p -> lower(p.name));
                break;
            default:
                return out; // original order
        }
        out.sort(byMode);
        return out;
    }

    /** 0 = real delay measured, 1 = TCPing only, 2 = none/failed. */
    public static int pingKindRank(Profile p) {
        if (p == null || p.displayedPingMs() < 0) return 2;
        return "tcp".equals(p.displayedPingKind()) ? 1 : 0;
    }

    /** Best measured ping for sorting; Long.MAX_VALUE when none. */
    public static long bestPing(Profile p) {
        if (p == null) return Long.MAX_VALUE;
        long shown = p.displayedPingMs();
        return shown >= 0 ? shown : Long.MAX_VALUE;
    }

    public static boolean anyMeasured(List<Profile> list) {
        if (list == null) return false;
        for (Profile p : list) if (bestPing(p) != Long.MAX_VALUE) return true;
        return false;
    }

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
    public static LinkedHashMap<String, List<Profile>> groupProfiles(
            List<Profile> sorted, String mode,
            java.util.Set<String> favoriteIds, List<String> subIds) {
        LinkedHashMap<String, List<Profile>> groups = new LinkedHashMap<>();
        if (sorted == null) return groups;
        String m = mode == null ? "" : mode.trim().toLowerCase(Locale.ROOT);
        if ("protocol".equals(m)) {
            for (Profile p : sorted) {
                if (p == null) continue;
                groups.computeIfAbsent(p.badge(), k -> new ArrayList<>()).add(p);
            }
            return groups;
        }
        if ("favorites".equals(m)) groups.put("__fav", new ArrayList<>());
        if (subIds != null) {
            for (String id : subIds) {
                if (id != null && !id.isEmpty()) groups.put(id, new ArrayList<>());
            }
        }
        groups.put("", new ArrayList<>());
        for (Profile p : sorted) {
            if (p == null) continue;
            if ("favorites".equals(m) && favoriteIds != null
                    && favoriteIds.contains(p.id)) {
                groups.get("__fav").add(p);
            } else {
                String key = groups.containsKey(p.subscriptionId)
                        ? p.subscriptionId : "";
                groups.get(key).add(p);
            }
        }
        return groups;
    }

    // --------------------------------------------------------------- cleanup

    /** One planned removal: the exact instance plus why it was planned. */
    public static final class CleanupEntry {
        public final Profile profile;
        /** "duplicate", "invalid" or "duplicate+invalid". */
        public final String reason;
        /** Issue codes; empty for a pure duplicate. */
        public final List<String> issues;
        CleanupEntry(Profile profile, String reason, List<String> issues) {
            this.profile = profile;
            this.reason = reason;
            this.issues = issues;
        }
    }

    /**
     * Preview of a cleanup, built by {@link #planCleanup}. Nothing is
     * removed until {@link #applyCleanup} runs, so the UI can show the
     * plan and let the user confirm.
     */
    public static final class CleanupPlan {
        public final List<CleanupEntry> entries = new ArrayList<>();
        /** Every planned instance, in list order (same set as entries). */
        public final List<Profile> toRemove = new ArrayList<>();
        /** Planned instances that are extra copies of a kept profile. */
        public final List<Profile> duplicates = new ArrayList<>();
        /** Planned instances that are invalid / cannot connect. */
        public final List<Profile> invalid = new ArrayList<>();
        public boolean isEmpty() { return entries.isEmpty(); }
        public int size() { return entries.size(); }
    }

    /** Issue codes that make a profile invalid for cleanup purposes. */
    static List<String> invalidIssues(Profile p) {
        List<String> iss = new ArrayList<>();
        if (p.id == null || p.id.isEmpty()) iss.add("missing-id");
        // Custom MITM/Serverless profiles legitimately have no
        // address/port (the subscription inside carries servers);
        // planning them invalid would wipe them on cleanup.
        boolean noAddr = "aether".equals(p.protocol)
                || "psiphon".equals(p.protocol)
                || "custom".equals(p.protocol);
        if ((p.address == null || p.address.isEmpty()) && !noAddr) {
            iss.add("missing-address");
        }
        if ((p.port < 1 || p.port > 65535) && !noAddr) iss.add("bad-port");
        // Only structurally broken profiles are cleanup-invalid.
        // Consent/fixable states (insecure consent, hy2 pin) must
        // never be deleted by cleanup.
        String c = p.connectability();
        if (!p.isConnectable() && c != null && c.startsWith("invalid")
                && !iss.contains(c)) {
            iss.add(c);
        }
        return iss;
    }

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
    public static CleanupPlan planCleanup(List<Profile> list) {
        CleanupPlan plan = new CleanupPlan();
        if (list == null) return plan;

        Map<Profile, List<String>> issues = new IdentityHashMap<>();
        for (Profile p : list) {
            if (p == null) continue;
            List<String> iss = invalidIssues(p);
            if (!iss.isEmpty()) issues.put(p, iss);
        }

        Map<Profile, Boolean> plannedDuplicate = new IdentityHashMap<>();
        Map<String, List<Profile>> byId = new LinkedHashMap<>();
        for (Profile p : list) {
            if (p == null || p.id == null || p.id.isEmpty()) continue;
            byId.computeIfAbsent(p.id, k -> new ArrayList<>()).add(p);
        }
        for (List<Profile> group : byId.values()) {
            if (group.size() < 2) continue;
            Profile keeper = null;
            for (Profile p : group) {
                if (keeper == null || keeperScore(p, issues) > keeperScore(keeper, issues)) {
                    keeper = p;
                }
            }
            for (Profile p : group) {
                if (p != keeper) plannedDuplicate.put(p, Boolean.TRUE);
            }
        }

        for (Profile p : list) {
            if (p == null) continue;
            boolean dup = plannedDuplicate.containsKey(p);
            List<String> iss = issues.get(p);
            if (!dup && iss == null) continue;
            String reason = dup && iss != null ? "duplicate+invalid"
                    : dup ? "duplicate" : "invalid";
            plan.entries.add(new CleanupEntry(p, reason,
                    iss == null ? new ArrayList<>() : new ArrayList<>(iss)));
            plan.toRemove.add(p);
            if (dup) plan.duplicates.add(p);
            if (iss != null) plan.invalid.add(p);
        }
        return plan;
    }

    /** Keeper preference: valid beats invalid, then manual, then best ping. */
    private static long keeperScore(Profile p, Map<Profile, List<String>> issues) {
        long score = 0;
        if (!issues.containsKey(p)) score += 1L << 40;
        if (p.manual) score += 1L << 16;
        long ping = p.pingMs < 0 ? 60000L : Math.min(p.pingMs, 60000L);
        score += (60000L - ping);
        return score;
    }

    /**
     * Apply a plan: removes the planned instances (by identity) from
     * {@code list} in place and returns how many were actually removed.
     */
    public static int applyCleanup(List<Profile> list, CleanupPlan plan) {
        if (list == null || plan == null) return 0;
        Map<Profile, Boolean> remove = new IdentityHashMap<>();
        for (Profile p : plan.toRemove) {
            if (p != null) remove.put(p, Boolean.TRUE);
        }
        int before = list.size();
        list.removeIf(p -> p != null && remove.containsKey(p));
        return before - list.size();
    }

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
    public static boolean upsertById(List<Profile> fresh, Profile saved,
                                     String replaceId) {
        if (fresh == null || saved == null) return false;
        for (int i = 0; i < fresh.size(); i++) {
            Profile p = fresh.get(i);
            if (p != null && replaceId != null && !replaceId.isEmpty()
                    && replaceId.equals(p.id)) {
                fresh.set(i, saved);
                return true;
            }
        }
        for (int i = 0; i < fresh.size(); i++) {
            Profile p = fresh.get(i);
            if (p != null && saved.id != null && saved.id.equals(p.id)) {
                fresh.set(i, saved);
                return true;
            }
        }
        fresh.add(saved);
        return false;
    }

    /** Remove every entry whose id is in ids; returns the count. */
    public static int removeByIds(List<Profile> fresh,
                                  java.util.Set<String> ids) {
        if (fresh == null || ids == null || ids.isEmpty()) return 0;
        int before = fresh.size();
        fresh.removeIf(p -> p != null && ids.contains(p.id));
        return before - fresh.size();
    }

    /**
     * Apply a confirmed cleanup plan to the fresh list: re-plan on
     * fresh data (instances changed since the preview) but remove
     * only entries whose id AND reason were in the confirmed plan,
     * so a profile added after the preview is never deleted by a
     * stale confirmation and the duplicate keeper survives.
     */
    public static int applyCleanupFresh(List<Profile> fresh,
                                        CleanupPlan confirmed) {
        if (fresh == null || confirmed == null) return 0;
        java.util.Set<String> confirmedKeys = new java.util.HashSet<>();
        for (CleanupEntry e : confirmed.entries) {
            if (e.profile != null && e.profile.id != null
                    && !e.profile.id.isEmpty()) {
                confirmedKeys.add(e.profile.id + "|" + e.reason);
            }
        }
        if (confirmedKeys.isEmpty()) return 0;
        CleanupPlan now = planCleanup(fresh);
        java.util.Set<Profile> remove =
                java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        for (CleanupEntry e : now.entries) {
            if (e.profile != null && e.profile.id != null
                    && confirmedKeys.contains(
                            e.profile.id + "|" + e.reason)) {
                remove.add(e.profile);
            }
        }
        int before = fresh.size();
        fresh.removeIf(p -> p != null && remove.contains(p));
        return before - fresh.size();
    }

    // ----------------------------------------------------------------- merge

    /** Result of {@link #mergeImport}: merged list plus import accounting. */
    public static final class MergeResult {
        public final List<Profile> profiles = new ArrayList<>();
        /** Incoming profiles whose id was new. */
        public int added = 0;
        /** Incoming profiles dropped because their id already existed. */
        public int duplicates = 0;
        /** Existing profiles whose name was refreshed from the import. */
        public int updated = 0;
        /** Incoming new profiles refused by the profile cap. */
        public int capped = 0;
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
    public static MergeResult mergeImport(List<Profile> existing, List<Profile> incoming) {
        MergeResult r = new MergeResult();
        Map<String, Profile> byId = new HashMap<>();
        java.util.Set<String> existingIds = new java.util.HashSet<>();
        if (existing != null) {
            for (Profile p : existing) {
                if (p == null) continue;
                if (p.id == null || p.id.isEmpty()) { r.profiles.add(p); continue; }
                existingIds.add(p.id);
                Profile kept = byId.get(p.id);
                if (kept == null) {
                    byId.put(p.id, p);
                    r.profiles.add(p);
                } else {
                    mergeFlagsInto(kept, p);
                }
            }
        }
        if (incoming != null) {
            for (Profile p : incoming) {
                if (p == null) continue;
                if (p.id == null || p.id.isEmpty()) {
                    r.profiles.add(p);
                    r.added++;
                    continue;
                }
                Profile kept = byId.get(p.id);
                if (kept == null) {
                    // Cap at merge, not silently at next decode
                    // after restart (audit v2.30).
                    if (r.profiles.size() >= StoreData.MAX_PROFILES) {
                        r.capped++;
                        continue;
                    }
                    byId.put(p.id, p);
                    r.profiles.add(p);
                    r.added++;
                } else {
                    r.duplicates++;
                    if (existingIds.contains(p.id)
                            && p.name != null && !p.name.trim().isEmpty()
                            && !p.name.equals(kept.name)) {
                        kept.name = p.name;
                        r.updated++;
                    }
                }
            }
        }
        return r;
    }

    private static void mergeFlagsInto(Profile kept, Profile other) {
        kept.manual = kept.manual || other.manual;
        if (other.pingMs >= 0 && (kept.pingMs < 0 || other.pingMs < kept.pingMs)) {
            kept.pingMs = other.pingMs;
        }
    }

    private static String lower(String s) {
        return s == null ? "" : s.toLowerCase(Locale.ROOT);
    }
}
