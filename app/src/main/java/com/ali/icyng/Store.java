package com.ali.icyng;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Local-only storage, schema v2.
 * Profiles/subscriptions/rules/per-app live in one JSON blob
 * (StoreData) encrypted with AES-256-GCM under an Android Keystore key.
 * If the Keystore is unavailable the blob falls back to plaintext and
 * {@link #encryptionStatus()} reports "plaintext-fallback" honestly —
 * the UI must surface that, never claim encryption that is not there.
 * Non-secret settings (appearance/language/toggles) stay in plain prefs.
 * No config/secret is ever hardcoded or sent anywhere.
 */
public class Store {
    private static final String KEY_ALIAS = "icyng_store_v2";
    private final SharedPreferences sp;
    private String encryptionStatus = "unknown";
    // Process-wide decrypted-data cache: rendering a page must not
    // re-decrypt/re-parse the whole blob on the main thread. The raw
    // stored string is the cache key, so writes from another Store
    // instance (service/fetcher) invalidate it automatically.
    private static final Object CACHE_LOCK = new Object();
    private static StoreData.Data cachedData;
    private static String cachedRaw;

    public Store(Context c) {
        sp = c.getSharedPreferences("icyng", Context.MODE_PRIVATE);
        // Stored data from an older version must never crash open.
        try { migrateIfNeeded(); } catch (Throwable ignored) {}
        try { remapLegacyProfileIds(); } catch (Throwable ignored) {}
        try { resetDeletedPrefs(); } catch (Throwable ignored) {}
    }

    /**
     * v2.8 PattNG/PattN scope migration: preferences of deleted features
     * (multi-theme/icon changer, privacy card, DNS group, urltest
     * keep-top/region, LAN credentials, chain-to-combo exit, update
     * manifest state, global decoy/dialMode fields, renewal notices)
     * are removed so nothing resurrects them. Idempotent.
     */
    private void resetDeletedPrefs() {
        String[] dead = {"icon", "blockScreenshots",
                "clipboardAutoClear", "dnsPool", "dnsGroupMode",
                "dnsBypassIfFailed", "keepTop", "balancerRegion",
                "lanUser", "chainExitProfileId", "updateState",
                "cipherSuites", "fingerprint",
                "alpn", "echConfig"};
        SharedPreferences.Editor e = sp.edit();
        boolean dirty = false;
        for (String key : dead) {
            if (sp.contains(key)) { e.remove(key); dirty = true; }
        }
        for (String key : sp.getAll().keySet()) {
            if (key.startsWith("renewalNotify")) { e.remove(key); dirty = true; }
        }
        if ("singboxUrlTest".equals(getStr("balancerStrategy", ""))) {
            e.putString("balancerStrategy", "");
            dirty = true;
        }
        if (dirty) e.apply();
    }

    public String encryptionStatus() { return encryptionStatus; }

    // ------------------------------------------------------------ migration

    private void migrateIfNeeded() {
        if (sp.contains("dataEnc") || sp.contains("dataPlain")) {
            if (sp.contains("dataEnc")
                    && (sp.contains("dataPlain") || sp.contains("profiles")
                    || sp.contains("subUrl"))) {
                // Delete plaintext/legacy only after dataEnc proves
                // healthy (decrypt+decode, not corrupt/future): if the
                // encrypted blob is broken, plaintext may be the only
                // recoverable copy (audit v2.25).
                boolean healthy = false;
                try {
                    String json = decrypt(getStr("dataEnc", ""));
                    healthy = !StoreData.isCorrupt(json)
                            && !StoreData.isFutureVersion(json)
                            && StoreData.decode(json).droppedRecords == 0;
                } catch (Throwable ignored) {}
                if (healthy) {
                    // Map legacy selected id first: deleting
                    // "profiles" before the mapping below made the
                    // mapping unreachable and left a dead selected
                    // id (audit v2.30).
                    if (getInt("schemaVersion", 0) < 2
                            && sp.contains("profiles")) {
                        StoreData.Data legacy = StoreData.migrateLegacy(
                                getStr("profiles", "[]"),
                                getStr("subUrl", ""),
                                getStr("selected", ""));
                        if (!legacy.selectedId.isEmpty())
                            sp.edit().putString("selected",
                                    legacy.selectedId).commit();
                    }
                    sp.edit().remove("dataPlain").remove("profiles")
                            .remove("subUrl").commit();
                }
            }
            encryptionStatus = sp.contains("dataEnc") ? "keystore" : "plaintext-fallback";
            // A previous build may have written the v2 blob but left
            // the legacy selected id (old hashCode format) behind:
            // map it once so the user's station stays selected.
            if (getInt("schemaVersion", 0) < 2 && sp.contains("profiles")) {
                StoreData.Data cur = loadData();
                boolean selectedOk = false;
                for (Profile p : cur.profiles) {
                    if (p.id.equals(getSelectedId())) selectedOk = true;
                }
                if (!selectedOk) {
                    StoreData.Data legacy = StoreData.migrateLegacy(
                            getStr("profiles", "[]"), getStr("subUrl", ""),
                            getStr("selected", ""));
                    if (!legacy.selectedId.isEmpty()) {
                        sp.edit().putString("selected", legacy.selectedId)
                                .putInt("schemaVersion", 2).apply();
                        return;
                    }
                }
                sp.edit().putInt("schemaVersion", 2).apply();
            }
            return;
        }
        String legacyProfiles = getStr("profiles", null);
        if (legacyProfiles == null) {
            sp.edit().putInt("schemaVersion", 2).apply();
            return;
        }
        StoreData.Data d = StoreData.migrateLegacy(
                legacyProfiles, getStr("subUrl", ""), getStr("selected", ""));
        if (saveData(d)) {
            SharedPreferences.Editor e = sp.edit()
                    .putInt("schemaVersion", 2);
            if (!d.selectedId.isEmpty()) e.putString("selected", d.selectedId);
            if (sp.contains("dataEnc")) {
                // Only drop legacy keys once encrypted copy exists;
                // plaintext fallback keeps legacy as backup.
                e.remove("profiles").remove("subUrl");
            }
            e.apply();
        }
        // If save failed, legacy keys stay untouched for a later retry
        // and loadData() serves the migrated data in memory meanwhile.
    }

    // ---------------------------------------------------------------- crypto

    private SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            return ((KeyStore.SecretKeyEntry) ks.getEntry(KEY_ALIAS, null)).getSecretKey();
        }
        KeyGenerator gen = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        gen.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
        return gen.generateKey();
    }

    private String encrypt(String plain) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key());
        byte[] iv = cipher.getIV();
        byte[] ct = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        byte[] blob = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, blob, 0, iv.length);
        System.arraycopy(ct, 0, blob, iv.length, ct.length);
        return Base64.encodeToString(blob, Base64.NO_WRAP);
    }

    private String decrypt(String encoded) throws Exception {
        byte[] blob = Base64.decode(encoded, Base64.NO_WRAP);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // GCM IV generated by AndroidKeyStore is 12 bytes.
        cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, blob, 0, 12));
        return new String(cipher.doFinal(blob, 12, blob.length - 12), StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------ data

    /** Returns a deep copy: the cached instance is never shared, so
     *  one screen/service mutating its copy cannot rewrite another
     *  reader's data or make a failed save look saved. */
    public StoreData.Data loadData() {
        synchronized (CACHE_LOCK) {
            try {
                String enc = getStr("dataEnc", null);
                if (enc != null) {
                    if (cachedData != null && enc.equals(cachedRaw)) {
                        return cachedData.copy();
                    }
                    String json = null;
                    StoreData.Data d = null;
                    boolean encBad = false;
                    try {
                        json = decrypt(enc);
                        d = StoreData.decode(json);
                        encBad = !d.futureVersion
                                && StoreData.isCorrupt(json);
                    } catch (Throwable e) { encBad = true; }
                    if (!encBad) {
                        encryptionStatus = d.futureVersion
                                ? "future-version" : "keystore";
                        cachedData = d; cachedRaw = enc;
                        return d.copy();
                    }
                    // Corrupt enc + healthy plain: serve the plain
                    // copy instead of empty (audit v2.26). The bad
                    // enc blob is preserved on the next save.
                    String plain0 = getStr("dataPlain", null);
                    if (plain0 != null && !StoreData.isCorrupt(plain0)
                            && !StoreData.isFutureVersion(plain0)) {
                        StoreData.Data pd = StoreData.decode(plain0);
                        encryptionStatus = "corrupt";
                        cachedData = pd; cachedRaw = enc;
                        return pd.copy();
                    }
                    encryptionStatus = "decrypt-failed";
                    cachedData = null; cachedRaw = null;
                    return new StoreData.Data();
                }
                String plain = getStr("dataPlain", null);
                if (plain != null) {
                    if (cachedData != null && plain.equals(cachedRaw)) {
                        return cachedData.copy();
                    }
                    StoreData.Data d = StoreData.decode(plain);
                    encryptionStatus = d.futureVersion ? "future-version"
                            : StoreData.isCorrupt(plain) ? "corrupt"
                            : "plaintext-fallback";
                    cachedData = d; cachedRaw = plain;
                    return d.copy();
                }
            } catch (Throwable e) {
                // Corrupt/undecryptable blob: report via status, start empty
                // rather than crash. The blob is left in place (not wiped).
                encryptionStatus = "decrypt-failed";
                cachedData = null; cachedRaw = null;
                return new StoreData.Data();
            }
            // No v2 blob yet: if legacy data exists (migration save
            // failed earlier), serve it migrated in memory instead of
            // showing an empty app after an update.
            String legacy = getStr("profiles", null);
            if (legacy != null) {
                encryptionStatus = "legacy-pending";
                return StoreData.migrateLegacy(legacy,
                        getStr("subUrl", ""), getStr("selected", ""));
            }
            return new StoreData.Data();
        }
    }

    /** Atomic read-modify-write under the process-wide lock:
     *  fetcher merges and UI edits can no longer lose each
     *  other's changes between loadData and saveData (v2.33).
     *  The function mutates the fresh copy and returns whether
     *  to persist it. */
    public boolean updateData(
            java.util.function.Function<StoreData.Data, Boolean> fn) {
        synchronized (CACHE_LOCK) {
            StoreData.Data d = loadData();
            Boolean persist = fn.apply(d);
            if (persist == null || !persist) return false;
            return saveData(d);
        }
    }

    public boolean saveData(StoreData.Data d) {
        if (d == null) return false;
        synchronized (CACHE_LOCK) {
            boolean ok = saveDataLocked(d);
            if (ok) {
                // Cache a copy: later caller mutations are not saved
                // data until they are saved again.
                cachedData = d.copy();
                String enc = getStr("dataEnc", null);
                cachedRaw = enc != null ? enc : getStr("dataPlain", null);
            } else {
                cachedData = null; cachedRaw = null;
            }
            return ok;
        }
    }

    private boolean saveDataLocked(StoreData.Data d) {
        // A blob from a newer schema is preserved as-is: this build
        // must never downgrade/overwrite it with its empty view.
        if (d.futureVersion) {
            encryptionStatus = "future-version";
            return false;
        }
        // Never silently destroy a corrupt/undecryptable blob, even
        // when this instance never loaded it (audit fix).
        boolean corrupt = "decrypt-failed".equals(encryptionStatus)
                || "corrupt".equals(encryptionStatus)
                // Decode truncated something (caps/oversize params):
                // preserve the raw blob before this save rewrites
                // only the truncated view (audit v2.23).
                || d.droppedRecords > 0;
        {
            String plain = getStr("dataPlain", null);
            if (plain != null && StoreData.isFutureVersion(plain)) {
                encryptionStatus = "future-version";
                return false;
            }
            if (plain != null && StoreData.isCorrupt(plain)) corrupt = true;
            String enc0 = getStr("dataEnc", null);
            if (enc0 != null) {
                try {
                    String json0 = decrypt(enc0);
                    if (StoreData.isFutureVersion(json0)) {
                        encryptionStatus = "future-version";
                        return false;
                    }
                    if (StoreData.isCorrupt(json0)) corrupt = true;
                } catch (Exception e) { corrupt = true; }
            }
        }
        if (corrupt) {
            String enc = getStr("dataEnc", null);
            if (enc != null && !enc.equals(getStr("dataEncCorrupt", null))) {
                if (!sp.edit().putString("dataEncCorrupt", enc).commit())
                    return false;
            }
            String plain = getStr("dataPlain", null);
            if (plain != null
                    && !plain.equals(getStr("dataPlainCorrupt", null))) {
                if (!sp.edit().putString("dataPlainCorrupt", plain).commit())
                    return false;
            }
        }
        String json = StoreData.encode(d);
        // Decode treats >16MiB as corrupt/empty: refuse the save
        // instead of writing data that vanishes on restart (v2.35).
        if (json.length() > 16 * 1024 * 1024) {
            encryptionStatus = "too-large";
            return false;
        }
        try {
            String enc = encrypt(json);
            encryptionStatus = "keystore";
            return sp.edit().putString("dataEnc", enc).remove("dataPlain")
                    .remove("profiles").remove("subUrl")
                    .putInt("schemaVersion", 2).commit();
        } catch (Exception e) {
            // Never downgrade encrypted data to plaintext on a
            // transient Keystore failure (QA v2.17).
            if (getStr("dataEnc", null) != null) {
                encryptionStatus = "keystore-error";
                return false;
            }
            encryptionStatus = "plaintext-fallback";
            return sp.edit().putString("dataPlain", json)
                    .putInt("schemaVersion", 2).commit();
        }
    }

    
    // ------------------------------------------------------- profile helpers

    public List<Profile> loadProfiles() { return loadData().profiles; }

    /** Selected profile only (widget/tile refresh): copies one
     *  profile from the cache instead of deep-copying every
     *  profile/subscription/free-cache entry on each refresh. */
    public Profile loadSelectedProfile() {
        synchronized (CACHE_LOCK) {
            String raw = getStr("dataEnc", null);
            if (raw == null) raw = getStr("dataPlain", null);
            if (cachedData != null && raw != null && raw.equals(cachedRaw)) {
                String selId = getSelectedId();
                Profile first = null;
                for (Profile pr : cachedData.profiles) {
                    if (pr == null) continue;
                    if (first == null) first = pr;
                    if (pr.id != null && pr.id.equals(selId)) return pr.copy();
                }
                // Same resolver as the uncached path (audit v2.30):
                // data.selectedId is a real selection too.
                for (Profile pr : cachedData.profiles) {
                    if (pr != null && pr.id != null
                            && pr.id.equals(cachedData.selectedId))
                        return pr.copy();
                }
                boolean ever = (selId != null && !selId.isEmpty())
                        || (cachedData.selectedId != null
                            && !cachedData.selectedId.isEmpty());
                return ever || first == null ? null : first.copy();
            }
        }
        StoreData.Data data = loadData();
        List<Profile> profiles = data.profiles;
        String selId = getSelectedId();
        for (Profile pr : profiles) if (pr.id.equals(selId)) return pr;
        for (Profile pr : profiles)
            if (pr.id.equals(data.selectedId)) return pr;
        boolean ever = (selId != null && !selId.isEmpty())
                || (data.selectedId != null && !data.selectedId.isEmpty());
        return ever || profiles.isEmpty() ? null : profiles.get(0);
    }

    public boolean saveProfiles(List<Profile> list) {
        synchronized (CACHE_LOCK) {
        StoreData.Data d = loadData();
        d.profiles = list == null ? new ArrayList<>() : new ArrayList<>(list);
        // Blob selection follows the pref, never a stale copy
        // that widget/boot could connect instead (audit v2.38).
        d.selectedId = getSelectedId();
        return saveData(d);
        }
    }

    /** Free-config cache (separate from the user's own profiles). */
    public List<Profile> loadFreeProfiles() { return loadData().freeProfiles; }

    public boolean saveFreeProfiles(List<Profile> list) {
        synchronized (CACHE_LOCK) {
        StoreData.Data d = loadData();
        d.freeProfiles = list == null ? new ArrayList<>() : new ArrayList<>(list);
        return saveData(d);
        }
    }

    public List<Subscription> loadSubscriptions() { return loadData().subscriptions; }

    public boolean saveSubscriptions(List<Subscription> subs) {
        synchronized (CACHE_LOCK) {
        StoreData.Data d = loadData();
        d.subscriptions.clear();
        if (subs != null) d.subscriptions.addAll(subs);
        return saveData(d);
        }
    }

    /** Upsert one subscription (by id) without touching profiles. */
    public boolean upsertSubscription(Subscription sub) {
        if (sub == null) return false;
        synchronized (CACHE_LOCK) {
        StoreData.Data d = loadData();
        boolean replaced = false;
        for (int i = 0; i < d.subscriptions.size(); i++) {
            if (d.subscriptions.get(i).id.equals(sub.id)) {
                d.subscriptions.set(i, sub);
                replaced = true;
            }
        }
        if (!replaced) {
            if (d.subscriptions.size() >= StoreData.MAX_SUBSCRIPTIONS)
                return false;
            d.subscriptions.add(sub);
        }
        return saveData(d);
        }
    }

    public List<Routing.Rule> loadRules() { return loadData().rules; }

    public boolean saveRules(List<Routing.Rule> rules) {
        synchronized (CACHE_LOCK) {
        StoreData.Data d = loadData();
        d.rules.clear();
        if (rules != null) d.rules.addAll(rules);
        return saveData(d);
        }
    }

    public Routing.PerApp loadPerApp() { return loadData().perApp; }

    public boolean savePerApp(Routing.PerApp perApp) {
        synchronized (CACHE_LOCK) {
        StoreData.Data d = loadData();
        d.perApp = perApp == null ? new Routing.PerApp() : perApp.copy();
        // Decode keeps only 500 packages; cap at save so the
        // rest do not silently flip routing after restart.
        if (d.perApp.packages.size() > 500) {
            java.util.List<String> keep = new java.util.ArrayList<>(
                    d.perApp.packages.subList(0, 500));
            d.perApp.packages.clear();
            d.perApp.packages.addAll(keep);
        }
        return saveData(d);
        }
    }

    // ------------------------------------------------------------ legacy API

    public String getSubUrl() {
        List<Subscription> subs = loadSubscriptions();
        return subs.isEmpty() ? "" : subs.get(0).url;
    }

    public void setSubUrl(String u) {
        if (u == null || u.trim().isEmpty()) return;
        upsertSubscription(new Subscription(u.trim()));
    }

    public String getSelectedId() { return getStr("selected", ""); }

    /** Backup settings are allowlisted (StoreData): a supplied
     *  backup can never enable allowInsecure/LAN/proxy-only or
     *  carry credentials (proxyPass) out in an export. */
    private static boolean backupExcludedKey(String k) {
        return !StoreData.backupSettingAllowed(k);
    }

    /** Typed settings snapshot for encrypted backup. */
    public java.util.Map<String, String> settingsSnapshot() {
        java.util.Map<String, String> out = new java.util.LinkedHashMap<>();
        for (java.util.Map.Entry<String, ?> e : sp.getAll().entrySet()) {
            if (backupExcludedKey(e.getKey())) continue;
            Object v = e.getValue();
            if (v instanceof Boolean) out.put(e.getKey(), "b:" + v);
            else if (v instanceof Long) out.put(e.getKey(), "l:" + v);
            else if (v instanceof Integer) out.put(e.getKey(), "i:" + v);
            else if (v instanceof Float) out.put(e.getKey(), "f:" + v);
            else if (v instanceof String) out.put(e.getKey(), "s:" + v);
        }
        return out;
    }

    /** Strict pre-validation: any malformed typed entry rejects
     *  the whole settings import instead of silently restoring a
     *  partial set and reporting success (audit v2.36). */
    public boolean settingsValid(java.util.Map<String, String> settings) {
        if (settings == null) return true;
        for (java.util.Map.Entry<String, String> e : settings.entrySet()) {
            String k = e.getKey(), v = e.getValue();
            if (backupExcludedKey(k)) continue;
            if (v == null || v.length() < 2 || v.charAt(1) != ':')
                return false;
            String body = v.substring(2);
            try {
                switch (v.charAt(0)) {
                    case 'b':
                        if (!"true".equals(body) && !"false".equals(body))
                            return false;
                        break;
                    case 'l': Long.parseLong(body); break;
                    case 'i': Integer.parseInt(body); break;
                    case 'f': Float.parseFloat(body); break;
                    case 's': break;
                    default: return false;
                }
            } catch (Exception ex) { return false; }
        }
        return true;
    }

    private void putSettings(SharedPreferences.Editor ed,
            java.util.Map<String, String> settings) {
        if (settings == null) return;
        for (java.util.Map.Entry<String, String> e : settings.entrySet()) {
            String k = e.getKey(), v = e.getValue();
            if (backupExcludedKey(k) || v == null || v.length() < 2) continue;
            switch (v.charAt(0)) {
                case 'b': ed.putBoolean(k, Boolean.parseBoolean(v.substring(2))); break;
                case 'l': ed.putLong(k, Long.parseLong(v.substring(2))); break;
                case 'i': ed.putInt(k, Integer.parseInt(v.substring(2))); break;
                case 'f': ed.putFloat(k, Float.parseFloat(v.substring(2))); break;
                case 's': ed.putString(k, v.substring(2)); break;
                default: break;
            }
        }
    }

    public boolean applySettings(java.util.Map<String, String> settings) {
        if (!settingsValid(settings)) return false;
        if (settings == null || settings.isEmpty()) return true;
        SharedPreferences.Editor ed = sp.edit();
        putSettings(ed, settings);
        return ed.commit();
    }

    /** Atomic backup import: merged data blob + settings +
     *  selected id land in ONE commit under the process lock, so
     *  a crash/failure cannot leave a half-restored state and a
     *  concurrent fetcher merge is not overwritten (audit v2.36).
     *  The merge function runs on the fresh data inside the lock
     *  and returns the selected id to store ("" = keep current). */
    public boolean importBackupAtomic(
            java.util.function.Function<StoreData.Data, String> merge,
            java.util.Map<String, String> settings) {
        if (!settingsValid(settings)) return false;
        synchronized (CACHE_LOCK) {
            StoreData.Data d = loadData();
            String selected = merge.apply(d);
            if (d.futureVersion) return false;
            // Preserve a corrupt/dropped blob before import
            // overwrites it, same as saveDataLocked (audit v2.38).
            {
                boolean corrupt = d.droppedRecords > 0
                        || "corrupt".equals(encryptionStatus)
                        || "decrypt-failed".equals(encryptionStatus);
                String plain0 = getStr("dataPlain", null);
                if (plain0 != null && StoreData.isFutureVersion(plain0))
                    return false;
                if (plain0 != null && StoreData.isCorrupt(plain0))
                    corrupt = true;
                String enc0 = getStr("dataEnc", null);
                if (enc0 != null) {
                    try {
                        String json0 = decrypt(enc0);
                        if (StoreData.isFutureVersion(json0)) return false;
                        if (StoreData.isCorrupt(json0)) corrupt = true;
                    } catch (Exception e) { corrupt = true; }
                }
                if (corrupt) {
                    if (enc0 != null && !enc0.equals(
                            getStr("dataEncCorrupt", null))
                            && !sp.edit().putString("dataEncCorrupt", enc0)
                                    .commit())
                        return false;
                    if (plain0 != null && !plain0.equals(
                            getStr("dataPlainCorrupt", null))
                            && !sp.edit().putString("dataPlainCorrupt", plain0)
                                    .commit())
                        return false;
                }
            }
            String json = StoreData.encode(d);
            if (json.length() > 16 * 1024 * 1024) {
                encryptionStatus = "too-large";
                return false;
            }
            SharedPreferences.Editor ed = sp.edit();
            try {
                ed.putString("dataEnc", encrypt(json))
                        .remove("dataPlain").remove("profiles")
                        .remove("subUrl").putInt("schemaVersion", 2);
                encryptionStatus = "keystore";
            } catch (Exception e) {
                if (getStr("dataEnc", null) != null) {
                    encryptionStatus = "keystore-error";
                    return false;
                }
                ed.putString("dataPlain", json)
                        .putInt("schemaVersion", 2);
                encryptionStatus = "plaintext-fallback";
            }
            putSettings(ed, settings);
            if (selected != null && !selected.isEmpty())
                ed.putString("selected", selected);
            boolean ok = ed.commit();
            if (ok) {
                cachedData = d.copy();
                String enc = getStr("dataEnc", null);
                cachedRaw = enc != null ? enc : getStr("dataPlain", null);
            } else {
                cachedData = null; cachedRaw = null;
            }
            return ok;
        }
    }
    public void setSelectedId(String id) {
        synchronized (CACHE_LOCK) {
            sp.edit().putString("selected", id).apply();
            if (cachedData != null) cachedData.selectedId = id;
        }
    }
    // Type-safe getters: a pref whose stored type changed across an
    // app update must return the default, never crash on open
    // (ClassCastException from SharedPreferences typed getters).
    public boolean getBool(String k, boolean def) {
        try { return sp.getBoolean(k, def); }
        catch (ClassCastException e) { return def; }
    }
    public void setBool(String k, boolean v) { sp.edit().putBoolean(k, v).apply(); }
    /** Synchronous save for safety toggles; false = not persisted. */
    public boolean setBoolCommit(String k, boolean v) {
        try { return sp.edit().putBoolean(k, v).commit(); }
        catch (Throwable e) { return false; }
    }
    /** LAN proxy credentials encrypted with the Keystore key,
     *  never plaintext prefs (audit v2.36). Legacy plaintext is
     *  migrated and removed on first read; if encryption is
     *  unavailable the value is not stored at all (fail closed). */
    public String getSecretStr(String k) {
        String enc = getStr(k + "Enc", null);
        if (enc != null) {
            try { return decrypt(enc); } catch (Exception e) { return ""; }
        }
        String plain = getStr(k, null);
        if (plain != null) {
            setSecretStr(k, plain);
            return plain;
        }
        return "";
    }
    public boolean setSecretStr(String k, String v) {
        try {
            String enc = encrypt(v == null ? "" : v);
            return sp.edit().putString(k + "Enc", enc).remove(k).commit();
        } catch (Exception e) {
            sp.edit().remove(k).apply();
            return false;
        }
    }

    /** One-time v2.37 remap of pref-held profile ids (selected,
     *  chain, favorites) from the legacy identity formula. */
    public void remapLegacyProfileIds() {
        try {
            StoreData.Data d = loadData();
            // Unambiguous only (audit v2.53): last-wins map could
            // remap selection/chain/favorites to a wrong server,
            // and a current canonical id must never be remapped.
            java.util.Map<String, String> map =
                    StoreData.unambiguousLegacyMap(
                            d.profiles, d.freeProfiles);
            java.util.Set<String> ambiguous =
                    StoreData.legacyAmbiguousIds(
                            d.profiles, d.freeProfiles);
            java.util.Set<String> canonical =
                    new java.util.HashSet<>();
            for (Profile pr : d.profiles) canonical.add(pr.id);
            for (Profile pr : d.freeProfiles) canonical.add(pr.id);
            if (map.isEmpty() && ambiguous.isEmpty()) return;
            SharedPreferences.Editor e = sp.edit();
            boolean dirty = false;
            for (String key : new String[]{"selected", "chainProfileId"}) {
                String cur = getStr(key, "");
                if (canonical.contains(cur)) continue;
                if (ambiguous.contains(cur)) {
                    e.putString(key, ""); dirty = true;
                } else if (map.containsKey(cur)
                        && !map.get(cur).equals(cur)) {
                    e.putString(key, map.get(cur)); dirty = true;
                }
            }
            String fav = getStr("favoriteIds", "");
            if (!fav.isEmpty()) {
                java.util.LinkedHashSet<String> out =
                        new java.util.LinkedHashSet<>();
                for (String id : fav.split(",")) {
                    if (id.isEmpty()) continue;
                    if (canonical.contains(id)) out.add(id);
                    else if (!ambiguous.contains(id))
                        out.add(map.getOrDefault(id, id));
                }
                String joined = String.join(",", out);
                if (!joined.equals(fav)) {
                    e.putString("favoriteIds", joined); dirty = true;
                }
            }
            if (dirty) e.commit();
        } catch (Throwable ignored) {}
    }

    public String getStr(String k, String def) {
        try { String v = sp.getString(k, def); return v == null ? def : v; }
        catch (ClassCastException e) { return def; }
    }
    public void setStr(String k, String v) { sp.edit().putString(k, v).apply(); }
    /** Synchronous save (was-connected must survive an app
     *  update killing the process, v2.56). */
    public boolean setStrCommit(String k, String v) {
        try { return sp.edit().putString(k, v).commit(); }
        catch (Throwable e) { return false; }
    }
    public int getInt(String k, int def) {
        try { return sp.getInt(k, def); }
        catch (ClassCastException e) {
            try { return (int) sp.getLong(k, def); }
            catch (ClassCastException e2) { return def; }
        }
    }
    public void setInt(String k, int v) { sp.edit().putInt(k, v).apply(); }
    public long getLong(String k, long def) {
        try { return sp.getLong(k, def); }
        catch (ClassCastException e) {
            try { return sp.getInt(k, (int) def); }
            catch (ClassCastException e2) { return def; }
        }
    }
    public void setLong(String k, long v) { sp.edit().putLong(k, v).apply(); }
    public boolean setLongCommit(String k, long v) {
        try { return sp.edit().putLong(k, v).commit(); }
        catch (Throwable e) { return false; }
    }

    /** Full engine options from settings + stored rules/pool/chain. */
    public XrayConfig.Options options() {
        StoreData.Data d = loadData();
        XrayConfig.Options o = new XrayConfig.Options();
        o.iranBypass = getBool("iranBypass", true); // owner: Iranian sites/apps direct by default
        o.blockAds = getBool("blockAds", false);
        o.blockAdult = getBool("blockAdult", false);
        o.blockQuic = getBool("blockQuic", false);
        o.lanBypass = getBool("lanBypass", true);
        o.ipv6 = getBool("ipv6", true);
        o.dnsServer = getStr("dns", "1.1.1.1");
        o.dnsMode = getStr("dnsMode", "plain");
        o.mtu = getInt("mtu", 1400);
        o.tunAddrV4 = getStr("vpnIfaceAddr", "172.19.0.1");
        o.proxyOnly = getBool("proxyOnly", false);
        o.socksPort = getInt("socksPort", 10808);
        o.httpPort = getInt("httpPort", 10809);
        o.lanShare = getBool("lanShare", false);
        o.customRules = d.rules;
        o.balancerStrategy = getStr("balancerStrategy", "");
        // Pool/chain copies never carry transient user consent; only
        // the main profile copy in the service may, per connect.
        for (Profile p : d.profiles) p.stripUserAllowInsecure();
        if (!o.balancerStrategy.isEmpty()) o.pool = d.profiles;
        String chainId = getStr("chainProfileId", "");
        if (!chainId.isEmpty()) {
            for (Profile p : d.profiles) {
                if (p.id.equals(chainId)) o.chainProfile = p;
            }
            if (o.chainProfile == null) o.chainMissing = true;
        }
        AntiDpi anti = new AntiDpi();
        anti.fragmentEnabled = getBool("fragmentEnabled", false);
        anti.fragmentPackets = getStr("fragmentPackets", "tlshello");
        anti.fragmentLengths = getStr("fragmentLengths", "10-20");
        anti.fragmentDelays = getStr("fragmentDelays", "10-20");
        anti.dialMode = getStr("dialMode", "");
        anti.decoySni = getStr("decoySni", "");
        anti.decoyMethod = getStr("decoyMethod", "swap");
        // Only fragment is a global setting; cipherSuites/fp/dialMode/ECH
        // and decoy fields apply per profile from the link itself.
        o.antiDpi = anti;
        o.logLevel = getStr("logLevel", "warning");
        if (!getBool("speedFixV220", false)) {
            // One-time: old defaults stalled video (dest override +
            // resolve-before-proxy). Apply fast defaults once; the
            // user can change them afterwards in Settings.
            setBool("sniffingRouteOnly", true);
            setStr("domainStrategy", "AsIs");
            setBool("speedFixV220", true);
        }
        o.sniffingEnabled = getBool("sniffing", true);
        o.sniffingRouteOnly = getBool("sniffingRouteOnly", true); // route-only: dest override breaks CDN/video
        o.domainStrategy = getStr("domainStrategy", "AsIs"); // IPIfNonMatch resolved every foreign domain before proxying: stalls
        o.fakeDns = getBool("fakeDns", false);
        o.preferIpv6 = getBool("preferIpv6", false);
        o.localDns = getBool("localDns", false);
        o.directDns = getStr("directDns", "");
        o.dnsParallel = getBool("dnsParallel", false);
        o.dnsServeStale = getBool("dnsServeStale", true);
        o.dnsHosts = getStr("dnsHosts", "");
        o.localProxy = getBool("localProxy", true);
        o.proxyUser = getSecretStr("proxyUser");
        o.proxyPass = getSecretStr("proxyPass");
        o.socksUdp = getBool("socksUdp", true);
        o.observatoryType = getStr("observatoryType", "leastPing");
        o.observatoryIntervalSec = getInt("observatoryInterval", 180);
        o.probeUrl = getStr("realDelayUrl", o.probeUrl);
        if (getBool("dynamicPort", false)) {
            o.socksPort = 20000 + new java.security.SecureRandom().nextInt(20000);
            o.httpPort = o.socksPort + 1;
        }
        // Stored values from an older version are clamped, never a
        // connect-time failure loop.
        return XrayConfig.clampOptions(o);
    }

}
