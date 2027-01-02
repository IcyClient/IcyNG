package com.ali.icyng

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.util.ArrayList
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Local-only storage, schema v2.
 * Profiles/subscriptions/rules/per-app live in one JSON blob
 * (StoreData) encrypted with AES-256-GCM under an Android Keystore key.
 * Plaintext primary is removed (owner decision): when the
 * Keystore is unavailable no readable blob is ever written;
 * saves fail closed and the store stays degraded/read-only
 * with encrypted recovery (dataEncPrev / backup generations).
 * A dataPlain blob left by an older build is never deleted
 * sight-unseen (it may be the only copy): it is migrated to
 * dataEnc and removed on the first successful encryption,
 * and served read-only ("plaintext-legacy") until then.
 * The same rule covers every other readable legacy copy:
 * profilesLegacyPreserved/subUrlLegacyPreserved (dropped
 * records from legacy migration) and legacy plaintext
 * secrets (proxyUser/proxyPass) and an old readable
 * dataPlainBackup are migrated to their encrypted keys
 * (…LegacyPreservedEnc / …Enc / dataPlainBackupLegacyEnc) and the
 * plaintext is removed only in the same commit, after
 * encryption succeeds. On any failure nothing readable is
 * written, overwritten or deleted: the legacy copy stays
 * untouched (read-only) for a later retry.
 * Non-secret settings (appearance/language/toggles) stay in plain prefs.
 * No config/secret is ever hardcoded or sent anywhere.
 */
open class Store {
    private var sp: SharedPreferences? = null
    private var backupSp: SharedPreferences? = null
    private var encryptionStatus: String? = "unknown"
    // Set only inside updateDataBackground under CACHE_LOCK.
    private var backgroundSave: Boolean = false
    // Process-wide decrypted-data cache: rendering a page must not
    // re-decrypt/re-parse the whole blob on the main thread. The raw
    // stored string is the cache key, so writes from another Store
    // instance (service/fetcher) invalidate it automatically.
    constructor(c: Context?) {
        sp = (c)!!.getSharedPreferences("icyng", Context.MODE_PRIVATE)
        backupSp = (c)!!.getSharedPreferences("icyng_backup", Context.MODE_PRIVATE)
        // One process lock for ALL store work (audit v3.04
        // third pass): construction (reset/restore/migrate/
        // remap/snapshot) raced setters/saves on other
        // threads. CACHE_LOCK is reentrant via synchronized.
        synchronized((CACHE_LOCK)!!) {
        initLocked()
        }
    }
    /** Canonical precision (qa306-fixed transfer): clear
     *  allowInsecure consent only for ids actually deleted,
     *  called only after the delete save succeeded. No broad
     *  prune: a degraded view must never clear consent for
     *  profiles it cannot see. */
    open fun clearAllowInsecureConsent(deletedIds: Collection<String?>?) {
        if (deletedIds == null || deletedIds.isEmpty()) return
        var e: SharedPreferences.Editor? = (sp)!!.edit()
        for (id in deletedIds) {
            if (id != null) { (e)!!.remove(StoreData.allowInsecureKey(id)); (e)!!.remove(StoreData.allowInsecurePinKey(id)); (e)!!.remove(StoreData.allowInsecurePinEndpointKey(id)) }
        }
        (e)!!.commit()
    }
    /** Plaintext backup removed (Ali final decision: no
     *  readable copy stays on the phone, only encrypted
     *  dataEncPrev). Delete any legacy plaintext backup key
     *  on open; primary and encrypted generations untouched. */
    /** Encrypted-only cleanup (v3.04 vc31300): plaintext
     *  corrupt generations are re-preserved encrypted under
     *  the corrupt generations before the plaintext keys are
     *  removed, in one atomic commit, deduped by decrypted
     *  plaintext, never evicting an existing encrypted
     *  corrupt generation. A plain raw with no free slot (or
     *  whose encryption fails) is kept and retried next open:
     *  preserving recoverable user data wins over purity.
     *  dataPlainBackup is NOT deleted here: final870
     *  migrateLegacyPlaintextEncrypted already preserved it
     *  encrypted (dataPlainBackupLegacyEnc) before this runs. */
    private fun purgeLegacyPlain313() {
        var existingRaw: MutableList<String?> = ArrayList<String?>()
        var existingPlain: MutableList<String?> = ArrayList<String?>()
        for (key in StoreData.CORRUPT_KEYS) {
            var v: String? = getStr(key, null)
            existingRaw.add(v)
            existingPlain.add(if (v == null) null else
                try { decrypt(v) } catch (e: Throwable) { null })
        }
        var plainRaws: MutableList<String?> = ArrayList<String?>()
        for (key in StoreData.PLAIN_CORRUPT_KEYS) {
            plainRaws.add(getStr(key, null))
        }
        var plan: List<Int> = StoreData.corruptPurgePlan(
            existingRaw, existingPlain, plainRaws)
        var ed: SharedPreferences.Editor? = (sp)!!.edit()
        var dirty: Boolean = false
        for (i in StoreData.PLAIN_CORRUPT_KEYS.indices) {
            var raw: String? = plainRaws[i] ?: continue
            var slot: Int = plan[i]
            if (slot == -2) {
                (ed)!!.remove(StoreData.PLAIN_CORRUPT_KEYS[i])
                dirty = true
            } else if (slot >= 0) {
                var enc: String? = try { encrypt(raw) }
                    catch (e: Throwable) { null }
                if (enc != null) {
                    (ed)!!.putString(StoreData.CORRUPT_KEYS[slot], enc)
                    (ed)!!.remove(StoreData.PLAIN_CORRUPT_KEYS[i])
                    dirty = true
                }
            }
        }
        if (dirty) (ed)!!.commit()
    }
    private fun removePlainBackupOnOpen() {
        // Table 4: delete the legacy readable backup ONLY
        // after a verified encrypted preservation exists
        // (decrypt equals the readable blob). Migration
        // failure (keystore/conflict) keeps the readable
        // copy for the next open; it is never rewritten.
        var plain: String? = getStr("dataPlainBackup", null)
        if (plain != null) {
            var preserved: String? = try {
                var enc: String? =
                    getStr("dataPlainBackupLegacyEnc", null)
                if (enc == null) null else decrypt(enc)
            } catch (e: Throwable) { null }
            if (StoreData.plainBackupRemovalAllowed(
                    plain, preserved)) {
                var ok: Boolean = (((sp)!!.edit())!!
                    .remove("dataPlainBackup"))!!.commit()
                if (!ok) {
                    // Commit failed: key stays, retried on
                    // next open; nothing else is touched.
                }
            }
        }
        // vc31300: readable corrupt copies are handled by
        // purgeLegacyPlain313 (preserved encrypted first,
        // kept for retry when no slot); deleting them here
        // would evict exactly the raws purge chose to keep.
    }
    /** Legacy readable primary migration (encrypted-only
     *  decision): when keystore is available, a healthy
     *  legacy dataPlain moves to dataEnc in one commit and
     *  the plaintext key is deleted in that same commit.
     *  Until migration succeeds the existing data is neither
     *  deleted nor overwritten; without keystore it stays
     *  readable-only/degraded and no new plaintext is ever
     *  written. */
    private fun migratePlainOnOpen() {
        if ((sp)!!.contains("dataEnc")) return
        var plain: String? = getStr("dataPlain", null)
            ?: return
        if (StoreData.isCorrupt(plain)
                || StoreData.isFutureVersion(plain)) return
        var d: StoreData.Data? = StoreData.decode(plain)
        if (d == null || d.futureVersion
                || d.droppedRecords > 0) return
        var enc: String = try { encrypt(plain) ?: return }
            catch (e: Throwable) { return }
        var ed: SharedPreferences.Editor? = (sp)!!.edit()
        (ed)!!.putString("dataEnc", enc)
        (ed)!!.remove("dataPlain")
        (ed)!!.putInt("schemaVersion", 2)
        if ((ed)!!.commit()) {
            encryptionStatus = "keystore"
            cachedStatus = "keystore"
            cachedData = d.copy()
            cachedRaw = enc
        }
    }
    private fun initLocked() {
        // Order (audit v3.02): dead prefs are reset BEFORE any
        // snapshot/restore, so the snapshot never captures (or
        // resurrects) deleted-feature/consent/state keys; the
        // snapshot is taken last, after migration + id remap,
        // so it is never stale by one open.
        try {
            resetDeletedPrefs()
            restoreSettingsIfWiped()
            resetDeletedPrefs()
        } catch (ignored: Throwable) {
        }
        // Stored data from an older version must never crash open.
        try {
            migrateIfNeeded()
        } catch (ignored: Throwable) {
        }
        try {
            purgeLegacyPlain313()
        } catch (ignored: Throwable) {
        }
        try {
            removePlainBackupOnOpen()
        } catch (ignored: Throwable) {
        }
        try {
            migratePlainOnOpen()
        } catch (ignored: Throwable) {
        }
        try {
            remapLegacyProfileIds()
        } catch (ignored: Throwable) {
        }
        try {
            snapshotSettings()
        } catch (ignored: Throwable) {
        }
        try {
            pruneStaleAllowInsecureOnOpen()
        } catch (ignored: Throwable) {
        }
    }
    /** Remove allowInsecure consent for profiles that no
     *  longer exist (v3.04 P0), so deleting a profile and
     *  re-importing the same id cannot resurrect consent.
     *  Only on a healthy view: a degraded/recovery load must
     *  never prune consent for profiles it cannot see. */
    private fun pruneStaleAllowInsecure(liveIds: Collection<String?>?) {
        val stale = StoreData.staleAllowInsecureKeys(
            (sp)!!.getAll().keys, liveIds)
        if (stale.isEmpty()) return
        var e: SharedPreferences.Editor? = (sp)!!.edit()
        for (k in stale) (e)!!.remove(k)
        (e)!!.commit()
    }
    private fun pruneStaleAllowInsecureOnOpen() {
        var d: StoreData.Data? = loadData()
        var healthy: Boolean = "keystore" == encryptionStatus
            || (getStr("dataEnc", null) == null
                && getStr("dataPlain", null) == null
                && getStr("profiles", null) == null
                && getStr("profilesLegacyPreserved", null) == null
                && getStr("profilesLegacyPreservedEnc", null) == null
                && getStr("dataPlainBackupLegacyEnc", null) == null
                && !anyGenerationBlob())
        if (!healthy || d == null || (d)!!.futureVersion
                || (d)!!.droppedRecords > 0) return
        // Free-cache profiles are live too (reaudit 50).
        pruneStaleAllowInsecure(StoreData.liveProfileIds(d))
    }
    /**
         * v2.8 PattNG/PattN scope migration: preferences of deleted features
         * (multi-theme/icon changer, privacy card, DNS group, urltest
         * keep-top/region, LAN credentials, chain-to-combo exit, update
         * manifest state, global decoy/dialMode fields, renewal notices)
         * are removed so nothing resurrects them. Idempotent.
         */
    private fun resetDeletedPrefs() {
        var dead: Array<String?>? = arrayOf("icon", "blockScreenshots", "clipboardAutoClear", "dnsPool", "dnsGroupMode", "dnsBypassIfFailed", "keepTop", "balancerRegion", "lanUser", "chainExitProfileId", "updateState", "cipherSuites", "fingerprint", "alpn", "echConfig")
        var e: SharedPreferences.Editor? = (sp)!!.edit()
        var dirty: Boolean = false
        __loop1@ for (key in (dead)!!) {
            if ((sp)!!.contains((key)!!)) {
                (e)!!.remove(key)
                dirty = true
            }
        }
        __loop2@ for (key in (((sp)!!.getAll())!!.keys)!!) {
            if ((key)!!.startsWith("renewalNotify")) {
                (e)!!.remove(key)
                dirty = true
            }
        }
        if ("singboxUrlTest".equals(getStr("balancerStrategy", ""))) {
            (e)!!.putString("balancerStrategy", "")
            dirty = true
        }
        if (dirty) {
            (e)!!.commit()
        }
    }
    open fun encryptionStatus(): String? {
        return encryptionStatus
    }
    // ------------------------------------------ update data-loss guard
    /** Settings snapshot in a second prefs file (v2.95): if an
     *  update ever leaves the main prefs empty/reset while the
     *  snapshot survives, settings + selection are restored
     *  instead of silently resetting. Secrets/data blobs are
     *  never copied here. */
    private fun snapshotSettings() {
        snapshotSettings(false)
    }
    /** force=true is an intentional settings change (import /
     *  applySettings / setter): the snapshot refreshes even if
     *  keys were legitimately removed, instead of staying
     *  stale and resurrecting them on restore (audit v3.02).
     *  // Commit, not apply (v3.05): synchronous commit;
     *  apply() could lose the snapshot to
     *  a kill right after the change it was meant to protect. */
    private fun snapshotSettings(force: Boolean) {
        synchronized((CACHE_LOCK)!!) {
        var all: MutableMap<String?, *>? = (sp)!!.getAll()
        // Equality = no write (audit v3.04 third pass):
        // every Store construction re-committed the whole
        // settings snapshot (fsync) even when nothing had
        // changed.
        fun eligible(m: Map<String?, *>?): Map<String?, Any?> {
            val out = LinkedHashMap<String?, Any?>()
            if (m != null) for ((k, v) in m) {
                if (StoreData.snapshotKeyAllowed(k)
                    && StoreData.typedSettingValid(k, v)) {
                    out[k] = v
                }
            }
            return out
        }
        if (eligible(all) == eligible((backupSp)!!.getAll())) return
        // Never let a partial reset overwrite a healthy snapshot,
        // and never copy secrets/consent keys (v3.01).
        if (!force && !StoreData.snapshotShouldReplace(all, (backupSp)!!.getAll())) return
        if (force && StoreData.snapshotEligibleCount(all) < 1
            && StoreData.snapshotEligibleCount((backupSp)!!.getAll()) >= 5) return
        var e: SharedPreferences.Editor? = (backupSp)!!.edit()
        // Preserve the P0 recovery snapshot across the settings
        // snapshot rewrite (v3.02): clear() here would delete
        // dataSnapKey/dataSnapEnc on the next save/start.
        var snapKey302: String? = (backupSp)!!.getString("dataSnapKey", null)
        var snapEnc302: String? = (backupSp)!!.getString("dataSnapEnc", null)
        var snapGen304: Long = (backupSp)!!.getLong("dataGenSnap", 0L)
        // Crash markers live in the same backup prefs (audit
        // v3.04): clear() here deleted lastCrashAtMs/Type on
        // every settings snapshot, erasing the crash record.
        var crashAt304: Any? = ((backupSp)!!.getAll())!!["lastCrashAtMs"]
        var crashType304: Any? = ((backupSp)!!.getAll())!!["lastCrashType"]
        (e)!!.clear()
        // Integrity marker inside the same commit (item 68):
        // restore verifies it, so a torn snapshot is rejected
        // whole instead of half-applied.
        (e)!!.putString("__snapshot_checksum",
            StoreData.snapshotChecksum(eligible(all)))
        if (snapKey302 != null) (e)!!.putString("dataSnapKey", snapKey302)
        if (snapEnc302 != null) (e)!!.putString("dataSnapEnc", snapEnc302)
        if (snapGen304 > 0L) (e)!!.putLong("dataGenSnap", snapGen304)
        if (crashAt304 is Long) (e)!!.putLong("lastCrashAtMs", crashAt304)
        if (crashType304 is String) (e)!!.putString("lastCrashType", crashType304)
        __loop295snap@ for ((k, v) in (all)!!) {
            if (!StoreData.snapshotKeyAllowed(k)
                || !StoreData.typedSettingValid(k, v)) continue@__loop295snap
            when (v) {
                is String -> (e)!!.putString(k, v)
                is Boolean -> (e)!!.putBoolean(k, v)
                is Int -> (e)!!.putInt(k, v)
                is Long -> (e)!!.putLong(k, v)
                is Float -> (e)!!.putFloat(k, v)
            }
        }
        // Integrity marker inside the same commit (item 68):
        // restore verifies it, so a torn snapshot is rejected
        // whole instead of half-applied.
        (e)!!.putString("__snapshot_checksum",
            StoreData.snapshotChecksum(eligible(all)))
        (e)!!.commit()
        }
    }
    private fun restoreSettingsIfWiped() {
        var main: MutableMap<String?, *>? = (sp)!!.getAll()
        var bak: MutableMap<String?, *>? = (backupSp)!!.getAll()
        // Only when main looks freshly reset (no schema/settings)
        // and a real snapshot exists; never overwrite live data.
        if (!StoreData.shouldRestoreSettings(main, bak)) return
        var storedSum68: String? = (bak)!!["__snapshot_checksum"] as? String
        if (storedSum68 != null) {
            // Verify over the same eligible subset that was
            // checksummed (backup prefs also hold snap/crash
            // keys that are not part of the settings snapshot).
            var bakEligible68 = LinkedHashMap<String?, Any?>()
            for ((k, v) in (bak)!!) {
                if (StoreData.snapshotKeyAllowed(k)
                    && StoreData.typedSettingValid(k, v)) {
                    bakEligible68[k] = v
                }
            }
            if (!storedSum68.equals(
                    StoreData.snapshotChecksum(bakEligible68))) {
                return
            }
        }
        var e: SharedPreferences.Editor? = (sp)!!.edit()
        __loop295rest@ for ((k, v) in (bak)!!) {
            if ((k == null) || ((main)!!.containsKey(k))
                || !StoreData.snapshotKeyAllowed(k)
                || !StoreData.typedSettingValid(k, v)) continue@__loop295rest
            when (v) {
                is String -> (e)!!.putString(k, v)
                is Boolean -> (e)!!.putBoolean(k, v)
                is Int -> (e)!!.putInt(k, v)
                is Long -> (e)!!.putLong(k, v)
                is Float -> (e)!!.putFloat(k, v)
            }
        }
        (e)!!.commit()
    }
    /** Previous healthy encrypted blob, rotated on every save
     *  (v2.95): a bad update/decrypt failure restores it instead
     *  of showing an empty app and then overwriting the data. */
    /** Slot generation stamps in prefs (audit v3.04 third
     *  pass): cover legacy blobs whose JSON has no
     *  generation, so recovery freshness works across the
     *  upgrade too. */
    private fun slotGen(key: String): Long = try {
        (sp)!!.getLong(key, 0L)
    } catch (e: ClassCastException) { 0L }
    private fun snapGen(): Long = try {
        (backupSp)!!.getLong("dataGenSnap", 0L)
    } catch (e: ClassCastException) { 0L }
    private fun nextGeneration(d: StoreData.Data?): Long {
        var m = maxOf(d?.generation ?: 0L,
            slotGen("dataGenEnc"), slotGen("dataGenPrev"),
            slotGen("dataGenBackup"), slotGen("dataGenBackup2"),
            slotGen("dataGenBackup3"), slotGen("dataGenPlain"),
            snapGen())
        // Corrupt/huge stamps must not overflow negative.
        return minOf(1000000000000L, maxOf(0L, m)) + 1L
    }
    private fun loadBackupData(): StoreData.Data? {
        // Freshest healthy rotated copy (audit v3.04 third
        // pass), same basis as display/guard — never the
        // first rich slot in a fixed order.
        var choice = recoveryChoice(null)
        if (choice.first >= 1) return choice.second
        // First decodable generation as last resort (qa):
        // BACKUP_KEYS + PREV_KEY are all read, a corrupt
        // generation 1 never masks a healthy older one.
        var firstDecodable: StoreData.Data? = null
        for (key in StoreData.BACKUP_KEYS + StoreData.PREV_KEY) {
            var bak: String? = getStr(key, null) ?: continue
            try {
                var json: String? = decrypt(bak)
                if (StoreData.isCorrupt(json)
                        || StoreData.isFutureVersion(json)) continue
                var dd: StoreData.Data? = StoreData.decode(json)
                if (StoreData.hasUserContent(dd)) return dd
                if (firstDecodable == null) firstDecodable = dd
            } catch (ignored: Throwable) { }
        }
        return firstDecodable
    }
    /** Any backup/corrupt generation blob still stored (v3.04):
     *  plaintext fallback and fresh-key generation must not
     *  orphan any of them, not just generation 1. */
    private fun anyGenerationBlob(): Boolean {
        if ((getStr(StoreData.PREV_KEY, null) != null)) return true
        for (key in StoreData.BACKUP_KEYS + StoreData.PREV_KEY) {
            if ((getStr(key, null) != null)) return true
        }
        for (key in StoreData.CORRUPT_KEYS) {
            if ((getStr(key, null) != null)) return true
        }
        for (key in StoreData.PLAIN_CORRUPT_KEYS) {
            if ((getStr(key, null) != null)) return true
        }
        return false
    }
    /** Preserve a raw unreadable blob in corrupt generations
     *  (v3.04): distinct blobs shift down instead of the single
     *  slot being overwritten; an already-preserved blob is a
     *  no-op, so repeated blocked saves write nothing. False
     *  only when the preservation commit itself failed. This
     *  never touches the primary blob. */
    private fun preserveCorruptGenerations(keys: Array<String>,
            raw: String?): Boolean {
        if ((raw == null)) return true
        var current: MutableList<String?> = ArrayList<String?>()
        for (key in keys) current.add(getStr(key, null))
        var rotated: List<String?> =
            StoreData.rotatedGenerations(current, raw)
        if ((rotated == current)) return true
        var ed: SharedPreferences.Editor? = (sp)!!.edit()
        for (i in keys.indices) {
            var v: String? = rotated[i]
            if ((v == null)) (ed)!!.remove(keys[i])
            else (ed)!!.putString(keys[i], v)
        }
        return (ed)!!.commit()
    }
    /** Rotate the previous healthy blob into backup generations
     *  inside the caller's editor/commit (v3.04), so primary +
     *  generations land atomically. Content-identical re-saves
     *  (same JSON under a fresh IV) do not push distinct older
     *  generations out. Very large blobs keep generation 1
     *  only: three near-cap copies in one prefs file would
     *  risk the whole store failing to load. */
    private fun rotateBackupGenerations(
            ed: SharedPreferences.Editor?, prevEnc: String?,
            prevJson: String?, prevGen: Long = 0L) {
        if ((prevEnc == null)) return
        var current: MutableList<String?> = ArrayList<String?>()
        for (key in StoreData.BACKUP_KEYS) current.add(getStr(key, null))
        if ((prevJson != null) && (current[0] != null)) {
            try {
                if ((prevJson)!!.equals(decrypt(current[0]))) return
            } catch (ignored: Throwable) { }
        }
        var rotated: List<String?> =
            StoreData.rotatedGenerations(current, prevEnc)
        // Per-slot generation stamps shift WITH their blobs
        // (reaudit 8): one shared dataGenBackup stamp made
        // every older generation look as fresh as the newest,
        // so recovery could resurrect deleted records.
        val stampKeys = arrayOf("dataGenPrev", "dataGenBackup",
            "dataGenBackup2", "dataGenBackup3")
        val oldStamps = stampKeys.map { slotGen(it) }
        val newStamps = listOf(prevGen, oldStamps[0],
            oldStamps[1], oldStamps[2])
        for (i in StoreData.BACKUP_KEYS.indices) {
            var v: String? = rotated[i]
            if ((v == null) || (i > 0 && (v)!!.length > 4194304)) {
                (ed)!!.remove(StoreData.BACKUP_KEYS[i])
                (ed)!!.remove(stampKeys[i])
            } else {
                (ed)!!.putString(StoreData.BACKUP_KEYS[i], v)
                (ed)!!.putLong(stampKeys[i], newStamps[i])
            }
        }
    }
    private fun clearBackupGenerations(ed: SharedPreferences.Editor?) {
        for (key in StoreData.BACKUP_KEYS) (ed)!!.remove(key)
        (ed)!!.remove("dataEncBackup")
        (ed)!!.remove(StoreData.PREV_KEY)
        for (key in StoreData.CORRUPT_KEYS) (ed)!!.remove(key)
        for (key in StoreData.PLAIN_CORRUPT_KEYS) (ed)!!.remove(key)
        // Healthy delete-all must not resurrect from the old
        // readable backup or its encrypted preservation.
        (ed)!!.remove("dataPlainBackup")
        (ed)!!.remove("dataPlainBackupLegacyEnc")
        for (k in arrayOf("dataGenPrev", "dataGenBackup",
                "dataGenBackup2", "dataGenBackup3")) {
            (ed)!!.remove(k)
        }
    }
    /** Probe the stored primary blob right now (v3.04, ali pc
     *  2be12813): null = healthy or no primary yet (first run /
     *  legacy migration may save); otherwise the explicit
     *  degraded status a routine save must be blocked with.
     *  Status fields alone are not trusted: a fresh instance
     *  reports "keystore" from mere key presence. A healthy
     *  encrypted primary wins over a stale corrupt plaintext
     *  leftover (the save removes it); a corrupt encrypted
     *  primary blocks even when plaintext/backup can be
     *  served, because saving would overwrite it. Backup or
     *  corrupt generations with no primary at all are
     *  degraded evidence, not a fresh start. */
    // Degraded state is persistent (ali pc 9f92f720): a blocked
    // save / process death must not forget it, or a later empty
    // QR/autosave looks healthy and clears backup generations.
    private fun persistDegraded304(status: String?) {
        try {
            if (status != null) {
                (((sp)!!.edit())!!.putString("degradedStatus", status))!!.commit()
            }
        } catch (ignored: Throwable) { }
    }
    private fun primaryDegradedStatus(): String? {
        var detected304: String? = primaryDegradedStatusInner()
        if (detected304 != null) {
            persistDegraded304(detected304)
            return detected304
        }
        // Primary healthy again (e.g. emoji blob now readable):
        // stale persisted degraded must not block forever.
        try {
            if (getStr("degradedStatus", null) != null) {
                (((sp)!!.edit())!!.remove("degradedStatus"))!!.commit()
            }
        } catch (ignored: Throwable) { }
        return null
    }
    private fun primaryDegradedStatusInner(): String? {
        var enc: String? = getStr("dataEnc", null)
        if ((enc != null)) {
            return try {
                var json: String? = decrypt(enc)
                when {
                    StoreData.isFutureVersion(json) -> "future-version"
                    StoreData.isCorrupt(json) -> "corrupt"
                    else -> null
                }
            } catch (e: Throwable) { "decrypt-failed" }
        }
        var plain: String? = getStr("dataPlain", null)
        if ((plain != null)) {
            // Legacy readable primary (older build): degraded/
            // read-only until migrated to dataEnc or explicitly
            // recovered encrypted; routine saves must not cement
            // it or overwrite it. It is never deleted sight-unseen.
            return when {
                StoreData.isFutureVersion(plain) -> "future-version"
                StoreData.isCorrupt(plain) -> "corrupt"
                else -> "plaintext-legacy"
            }
        }
        if (anyGenerationBlob()) {
            for (key in StoreData.BACKUP_KEYS) {
                if ((getStr(key, null) != null)) return "restored-backup"
            }
            return "decrypt-failed"
        }
        return null
    }
    /** Explicit degraded read-only contract (v3.04): routine
     *  saves are blocked and the primary blob is untouched
     *  while this is true; only an explicit user-confirmed
     *  backup import may replace it, after preservation. */
    open fun isDegradedReadOnly(): Boolean {
        return StoreData.isReadOnlyDegradedStatus(encryptionStatus)
            || StoreData.isReadOnlyDegradedStatus(cachedStatus)
            || primaryDegradedStatus() != null
    }
    /** A healthy recovery copy exists (v3.05): plain copy or a
     *  backup generation with user content, while the primary
     *  is degraded. Without a promotion path the read-only
     *  degraded state was permanent: every add/QR save was
     *  blocked forever and only an external backup import
     *  could un-trap the user. */
    open fun hasHealthyRecoveryCopy305(): Boolean {
        // Primary itself must be degraded; a stale cached
        // status must not offer to overwrite a healthy
        // primary with an older copy (QA vc30600).
        if (primaryDegradedStatus() == null) return false
        return healthyRecoveryCopy305() != null
    }
    private fun healthyRecoveryCopy305(): StoreData.Data? {
        var plain: String? = getStr("dataPlain", null)
        if (plain != null && !StoreData.isCorrupt(plain)
                && !StoreData.isFutureVersion(plain)) {
            var pd: StoreData.Data? = StoreData.decode(plain)
            if (StoreData.hasUserContent(pd)
                    && pd!!.droppedRecords == 0) return pd
        }
        var bak: StoreData.Data? = loadBackupData()
        if (bak != null && StoreData.hasUserContent(bak)
                && bak.droppedRecords == 0) return bak
        return null
    }
    /** Explicit user-confirmed recovery (v3.05): promote the
     *  healthy plain/backup copy to primary after preserving
     *  every unreadable raw blob in corrupt generations.
     *  Backup generations are kept. Future-version data is
     *  never touched. False leaves the primary untouched. */
    open fun recoverHealthyCopy305(): Boolean {
        synchronized((CACHE_LOCK)!!) {
            var degraded: String? = primaryDegradedStatus()
            if (degraded == null) {
                return false
            }
            if ("future-version" == degraded) return false
            var copy: StoreData.Data? = healthyRecoveryCopy305()
                ?: return false
            if (copy!!.futureVersion) return false
            copy.generation = nextGeneration(copy)
            copy.savedAtMs = System.currentTimeMillis()
            var json: String? = StoreData.encode(copy)
            if (json == null || json.length > 16 * 1024 * 1024) return false
            if (!StoreData.roundtripOk(copy, json)) return false
            var enc0: String? = getStr("dataEnc", null)
            var plain0: String? = getStr("dataPlain", null)
            if (enc0 != null) {
                if (!preserveCorruptGenerations(
                        StoreData.CORRUPT_KEYS, enc0)) return false
            }
            if (plain0 != null && StoreData.isCorrupt(plain0)) {
                if (!preservePlainCorruptEncrypted(plain0)) return false
            }
            var ed: SharedPreferences.Editor? = (sp)!!.edit()
            var statusAfter: String? = "keystore"
            // A richer legacy plain copy is preserved encrypted
            // in this same commit before dataPlain is removed;
            // if that is impossible, recovery does not proceed.
            if (!preservePlainInto(ed, copy)) {
                encryptionStatus = "keystore-error"
                return false
            }
            // Dropped legacy records are preserved encrypted in
            // this same commit before "profiles"/"subUrl" are
            // removed below; if that is impossible, recovery
            // does not proceed and nothing is deleted.
            if (!preserveLegacyInto(ed)) {
                encryptionStatus = "keystore-error"
                return false
            }
            try {
                (ed)!!.putString("dataEnc", encrypt(json))
                (ed)!!.remove("dataPlain")
            } catch (e: Exception) {
                // Plaintext primary is removed: recovery never
                // promotes a readable blob. Without encryption
                // the primary and the legacy plain copy stay
                // exactly as they are, degraded/read-only, and
                // encrypted recovery remains the only path.
                encryptionStatus = "keystore-error"
                return false
            }
            (ed)!!.remove("profiles"); (ed)!!.remove("subUrl")
            (ed)!!.putInt("schemaVersion", 2)
            (ed)!!.remove("degradedStatus")
            (ed)!!.putLong("dataGenEnc", copy.generation)
            var sel: String? = getSelectedId()
            if ((sel == null || sel.isEmpty())
                    && copy.selectedId != null
                    && copy.selectedId!!.isNotEmpty()) {
                (ed)!!.putString("selected", copy.selectedId)
            }
            var ok: Boolean = (ed)!!.commit()
            if (ok) {
                encryptionStatus = statusAfter
                cachedStatus = statusAfter
                cachedData = copy.copy()
                cachedRaw = getStr("dataEnc", null)
                    ?: getStr("dataPlain", null)
                try { snapshotSettings() } catch (ignored: Throwable) { }
            }
            return ok
        }
    }

    /** Recovery snapshot (P0 v3.02): last healthy data with user
     *  content, AES-GCM under a random app-private key in the
     *  separate icyng_backup prefs — NOT the Android Keystore.
     *  Root cause of the overnight/upgrade/crash losses:
     *  dataEnc, dataEncPrev and dataEncBackup share one
     *  Keystore key; when it is lost/invalidated (or the alias
     *  vanishes and key() silently generates a fresh one)
     *  every slot becomes undecryptable at once and the app
     *  opened empty with "decrypt-failed", after which an
     *  automatic save could overwrite the only copy. */
    private fun loadSnapshotData(): StoreData.Data? {
        try {
            var keyB64: String? = (backupSp)!!.getString("dataSnapKey", null)
            var encB64: String? = (backupSp)!!.getString("dataSnapEnc", null)
            if (keyB64 == null || encB64 == null) return null
            var json: String? = StoreData.snapshotDecrypt(
                Base64.decode(keyB64, Base64.NO_WRAP),
                Base64.decode(encB64, Base64.NO_WRAP))
            if (json == null || StoreData.isCorrupt(json)
                || StoreData.isFutureVersion(json)) return null
            return StoreData.decode(json)
        } catch (ignored: Throwable) {
            return null
        }
    }
    private fun loadSnapshotJson(): String? {
        try {
            var keyB64: String? = (backupSp)!!.getString("dataSnapKey", null)
            var encB64: String? = (backupSp)!!.getString("dataSnapEnc", null)
            if (keyB64 == null || encB64 == null) return null
            return StoreData.snapshotDecrypt(
                Base64.decode(keyB64, Base64.NO_WRAP),
                Base64.decode(encB64, Base64.NO_WRAP))
        } catch (ignored: Throwable) {
            return null
        }
    }
    /** Recovery candidates in priority order (audit v3.04):
     *  the caller's slot first, then prev, backup, snapshot.
     *  chooseRecoveryIndex picks the first healthy slot WITH
     *  content, so an empty plain/prev can never hide or
     *  cement over a richer snapshot. */
    private fun recoverySlots(priorityJson: String?): List<String?> {
        fun dec(slot: String): String? {
            var v: String? = getStr(slot, null)
            if (v == null) return null
            return try { decrypt(v) } catch (ignored: Throwable) { null }
        }
        // Backup generations 2/3 are recovery candidates too
        // (qa v3.04): a corrupt generation 1 must not mask a
        // healthy older generation.
        return listOf(priorityJson, dec("dataEncPrev"),
            dec("dataEncBackup"), dec("dataEncBackup2"),
            dec("dataEncBackup3"), loadSnapshotJson())
    }
    private fun recoveryChoice(priorityJson: String?):
            Pair<Int, StoreData.Data?> =
        recoveryChoice(priorityJson, 0L)
    private fun recoveryChoice(priorityJson: String?,
            priorityGen: Long): Pair<Int, StoreData.Data?> {
        var slots: List<String?> = recoverySlots(priorityJson)
        var gens: List<Long?> = listOf(priorityGen,
            slotGen("dataGenPrev"), slotGen("dataGenBackup"),
            slotGen("dataGenBackup2"), slotGen("dataGenBackup3"),
            snapGen())
        var idx: Int = StoreData.chooseRecoveryIndex(slots, gens)
        if (idx < 0) return Pair(-1, null)
        return Pair(idx, StoreData.decode(slots[idx]))
    }
    /** Richest readable copy across every slot (audit v3.04):
     *  the read-only guard compares against this, not against
     *  whichever poorer slot happened to decode first. */
    private fun richestReadableData(): StoreData.Data? {
        // Display and guard share ONE basis (audit v3.04
        // third pass): the freshest healthy slot across
        // main/plain/prev/backup/snapshot — not the richest
        // by record count, which resurrected deletions.
        var mainJson304: String? = try {
            var e304: String? = getStr("dataEnc", null)
            if (e304 == null) null else decrypt(e304)
        } catch (ignored: Throwable) { null }
        val plain304 = getStr("dataPlain", null)
        val slots = listOf(mainJson304, plain304) +
            recoverySlots(null).drop(1)
        val gens: List<Long?> = listOf(slotGen("dataGenEnc"),
            slotGen("dataGenPlain"), slotGen("dataGenPrev"),
            slotGen("dataGenBackup"), slotGen("dataGenBackup2"),
            slotGen("dataGenBackup3"), snapGen())
        val idx = StoreData.chooseRecoveryIndex(slots, gens)
        if (idx < 0) return null
        return StoreData.decode(slots[idx])
    }
    private fun writeSnapshot(json: String?, d: StoreData.Data?) {
        writeSnapshot(json, d, false)
    }
    /** clearIfEmpty only for an explicit healthy delete-all /
     *  import (audit v3.04): an empty degraded/plain view must
     *  never delete a richer recovery snapshot. */
    private fun writeSnapshot(json: String?, d: StoreData.Data?,
                              clearIfEmpty: Boolean) {
        try {
            if (!StoreData.hasUserContent(d)) {
                if (clearIfEmpty) {
                    ((backupSp)!!.edit())!!.remove("dataSnapEnc")
                        .remove("dataGenSnap")!!.commit()
                }
                return
            }
            // Never overwrite a NEWER snapshot with older data
            // (audit v3.04 third pass).
            val existingSnap = loadSnapshotData()
            if (existingSnap != null
                && maxOf(existingSnap.generation, snapGen())
                    > (d?.generation ?: 0L)) return
            var keyB64: String? = (backupSp)!!.getString("dataSnapKey", null)
            var key: ByteArray? = if (keyB64 == null) null
                else Base64.decode(keyB64, Base64.NO_WRAP)
            if (key == null || key.size != 32) {
                key = ByteArray(32)
                java.security.SecureRandom().nextBytes(key)
                keyB64 = Base64.encodeToString(key, Base64.NO_WRAP)
            }
            var blob: ByteArray? = StoreData.snapshotEncrypt(key, json)
            if (blob == null) return
            (((backupSp)!!.edit())!!.putString("dataSnapKey", keyB64))!!.putString("dataSnapEnc",
                    Base64.encodeToString(blob, Base64.NO_WRAP))
                .putLong("dataGenSnap", d?.generation ?: 0L)!!.commit()
        } catch (ignored: Throwable) {
        }
    }
    /** Self-heal after recovery: preserve the unreadable blob,
     *  re-encrypt recovered data under the current key. */
    private fun healRecovered(d: StoreData.Data?): Boolean {
        try {
            if (d == null || d.futureVersion) return false
            var enc: String? = getStr("dataEnc", null)
            if (enc != null) {
                var primaryJson: String? = try {
                    decrypt(enc)
                } catch (ignored: Throwable) { null }
                // Never overwrite a future-version primary.
                if (primaryJson != null
                        && StoreData.isFutureVersion(primaryJson)) {
                    return false
                }
                var primaryBad = primaryJson == null
                    || StoreData.isCorrupt(primaryJson)
                if (!primaryBad) {
                    // Healthy primary: an older recovery copy
                    // must not replace it (reaudit 7).
                    var primaryGen = maxOf(
                        StoreData.decode(primaryJson)?.generation
                            ?: 0L, slotGen("dataGenEnc"))
                    if (((d)!!.generation) < primaryGen
                            && StoreData.hasUserContent(
                                StoreData.decode(primaryJson))) {
                        return false
                    }
                } else {
                    // Preserve the unique corrupt blob in the
                    // corrupt generations and VERIFY it landed
                    // before overwriting the primary (reaudit
                    // 7): the old length-only single slot could
                    // drop it, and commit() was unchecked.
                    if (!preserveCorruptGenerations(
                            StoreData.CORRUPT_KEYS, enc)) {
                        return false
                    }
                    var preserved = StoreData.CORRUPT_KEYS.any {
                        getStr(it, null) == enc
                    }
                    if (!preserved) return false
                }
            }
            var json: String? = StoreData.encode(d)
            var ed: SharedPreferences.Editor? = (sp)!!.edit()
            (ed)!!.putString("dataEnc", encrypt(json))
            (ed)!!.putLong("dataGenEnc", (d)!!.generation)
            (ed)!!.putInt("schemaVersion", 2)
            if (!(ed)!!.commit()) return false
            // Read-back proof the healed primary is usable.
            return verifiedEncryptedCopy("dataEnc", json)
        } catch (ignored: Throwable) {
            return false
        }
    }
    // ------------------------------------------------------------ migration
    /** Preserve the legacy original when migration dropped
     *  records (audit v3.02 DATA): deleting "profiles"/
     *  "subUrl" after a partial decrypt/decode destroyed the
     *  only copy of the dropped records. Preservation is
     *  encrypted-only (owner decision): the exact legacy
     *  values go to profilesLegacyPreservedEnc /
     *  subUrlLegacyPreservedEnc inside the caller's editor,
     *  and any readable preserved copy an older build left
     *  is removed in that same commit. False = encryption
     *  unavailable or an existing encrypted copy holds a
     *  different value; nothing readable was written and
     *  the caller must not remove "profiles"/"subUrl" (the
     *  legacy copy stays untouched, read-only, for retry).
     *  The preserved keys are excluded from the settings
     *  snapshot and backup (snapshot filter drops …Enc). */
    private fun preserveLegacyInto(ed: SharedPreferences.Editor?): Boolean {
        // Readable preserved copies left by an older build are
        // migrated encrypted even when "profiles" is already
        // gone; a current dropped-record legacy must agree
        // with them or preservation fails closed (no loss).
        var profilesValue: String? = getStr("profilesLegacyPreserved", null)
        var subUrlValue: String? = getStr("subUrlLegacyPreserved", null)
        if ((sp)!!.contains("profiles")) {
            var legacy: StoreData.Data? = StoreData.migrateLegacy(
                getStr("profiles", "[]"), getStr("subUrl", ""),
                getStr("selected", ""))
            if (((legacy)!!.droppedRecords > 0)) {
                var curProfiles: String? = getStr("profiles", "")
                if ((profilesValue != null)
                        && !(profilesValue)!!.equals(curProfiles)) {
                    return false
                }
                profilesValue = curProfiles
                if ((sp)!!.contains("subUrl")) {
                    var curSubUrl: String? = getStr("subUrl", "")
                    if ((subUrlValue != null)
                            && !(subUrlValue)!!.equals(curSubUrl)) {
                        return false
                    }
                    subUrlValue = curSubUrl
                }
            }
        }
        if ((profilesValue != null) && !preserveLegacyValueInto(ed,
                "profilesLegacyPreserved",
                "profilesLegacyPreservedEnc", profilesValue)) {
            return false
        }
        if ((subUrlValue != null) && !preserveLegacyValueInto(ed,
                "subUrlLegacyPreserved",
                "subUrlLegacyPreservedEnc", subUrlValue)) {
            return false
        }
        return true
    }
    /** Remove readable legacy originals only when the
     *  surviving data provably contains everything they held
     *  (legacyCleanupSafe); otherwise preserve the raw
     *  originals encrypted first (never readable, never
     *  lost) and remove them in the same commit. False =
     *  preservation failed; caller aborts with originals
     *  untouched. */
    private fun preserveLegacyOriginalsInto(
            ed: SharedPreferences.Editor?,
            d: StoreData.Data?): Boolean {
        if (!(sp)!!.contains("profiles")) {
            (ed)!!.remove("subUrl")
            return true
        }
        var legacyKeep: StoreData.Data? = StoreData.migrateLegacy(
            getStr("profiles", "[]"), getStr("subUrl", ""),
            getStr("selected", ""))
        if (StoreData.legacyCleanupSafe(d, legacyKeep)) {
            (ed)!!.remove("profiles")
            (ed)!!.remove("subUrl")
            return true
        }
        var rawProfiles: String? = getStr("profiles", null)
        if ((rawProfiles != null) && !preserveLegacyValueInto(ed,
                "profilesLegacyPreserved",
                "profilesLegacyPreservedEnc", rawProfiles)) {
            return false
        }
        var rawSubUrl: String? = getStr("subUrl", null)
        if ((rawSubUrl != null) && !preserveLegacyValueInto(ed,
                "subUrlLegacyPreserved",
                "subUrlLegacyPreservedEnc", rawSubUrl)) {
            return false
        }
        (ed)!!.remove("profiles")
        (ed)!!.remove("subUrl")
        return true
    }
    /** Encrypt one readable legacy value into its encrypted
     *  key inside the caller's editor and remove the readable
     *  key in that same commit. An existing encrypted copy
     *  is never overwritten: identical content just scrubs
     *  the readable key, different/unreadable content fails
     *  closed so neither copy is lost. */
    private fun preserveLegacyValueInto(ed: SharedPreferences.Editor?,
            plainKey: String?, encKey: String?,
            value: String?): Boolean {
        var existingEnc: String? = getStr(encKey, null)
        if ((existingEnc != null)) {
            var existingPlain: String? = try {
                decrypt(existingEnc)
            } catch (e: Throwable) { null }
            if ((existingPlain == null)
                    || !(existingPlain)!!.equals(value)) {
                return false
            }
            (ed)!!.remove(plainKey)
            return true
        }
        return try {
            (ed)!!.putString(encKey, encrypt(value))
            (ed)!!.remove(plainKey)
            true
        } catch (e: Throwable) { false }
    }
    /** Standalone encrypted migration of readable legacy
     *  copies an older build left behind (preserved dropped
     *  records + plaintext secrets), retried on every Store
     *  creation. Each item commits on its own: encryption
     *  success and plaintext removal land together, failure
     *  discards that editor and leaves the readable copy
     *  exactly where it is (read-only) — never rewritten,
     *  overwritten or deleted sight-unseen. */
    private fun migrateLegacyPlaintextEncrypted() {
        var items: Array<Array<String?>?> = arrayOf(
            arrayOf("profilesLegacyPreserved",
                "profilesLegacyPreservedEnc"),
            arrayOf("subUrlLegacyPreserved",
                "subUrlLegacyPreservedEnc"),
            arrayOf("proxyUser", "proxyUserEnc"),
            arrayOf("proxyPass", "proxyPassEnc"),
            // Old readable backup blob (qa ali pc): never built
            // by this line, but an older build may have left it.
            // Preserve encrypted first, scrub readable only in
            // the same commit; failure leaves it untouched.
            arrayOf("dataPlainBackup", "dataPlainBackupLegacyEnc"))
        for (item in items) {
            var plainKey: String? = (item)!![0]
            var plain: String? = getStr(plainKey, null)
            if ((plain == null)) continue
            var ed: SharedPreferences.Editor? = (sp)!!.edit()
            if (preserveLegacyValueInto(ed, plainKey,
                    (item)!![1], plain)) {
                (ed)!!.commit()
            }
        }
    }
    /** Preserve a plaintext blob that carries records the
     *  surviving view does not (dropped or richer), instead
     *  of deleting it as migration cleanup. Preservation is
     *  encrypted-only: the raw plain JSON is encrypted into
     *  the corrupt generations, never copied readable into
     *  dataPlainCorrupt. If encryption is unavailable the
     *  caller must not remove dataPlain (see
     *  plainPreservationPossible); this returns false then. */
    private fun preservePlainInto(ed: SharedPreferences.Editor?,
            surviving: StoreData.Data?): Boolean {
        var plain: String? = getStr("dataPlain", null)
        if ((plain == null)) return true
        var decoded: StoreData.Data? = StoreData.decode(plain)
        if (((decoded)!!.droppedRecords > 0)
            || StoreData.userRecordCount(decoded)
                > StoreData.userRecordCount(surviving)
            || !StoreData.legacyCleanupSafe(surviving, decoded)) {
            return preservePlainEncryptedInto(ed, plain)
        }
        return true
    }
    /** Encrypt a raw legacy-plain blob into the corrupt
     *  generations inside the caller's editor/commit, and
     *  scrub any readable plain-corrupt copies an older
     *  build left (their content is preserved encrypted
     *  first when distinct). False = encryption unavailable;
     *  nothing readable was written and the caller must
     *  leave dataPlain untouched. */
    private fun preservePlainEncryptedInto(
            ed: SharedPreferences.Editor?, plain: String?): Boolean {
        if ((plain == null)
            && StoreData.PLAIN_CORRUPT_KEYS.all { getStr(it, null) == null }) {
            return true
        }
        return try {
            var current: MutableList<String?> = ArrayList<String?>()
            for (key in StoreData.CORRUPT_KEYS) current.add(getStr(key, null))
            // Older readable plain-corrupt copies are preserved
            // encrypted too (distinct contents only), then scrubbed.
            for (key in StoreData.PLAIN_CORRUPT_KEYS) {
                var old: String? = getStr(key, null)
                if ((old != null) && !(old)!!.equals(plain)) {
                    current = ArrayList(StoreData.rotatedGenerations(
                        current, encrypt(old)))
                }
            }
            var rotated: List<String?> = if ((plain == null)) current
                else StoreData.rotatedGenerations(current, encrypt(plain))
            for (i in StoreData.CORRUPT_KEYS.indices) {
                var v: String? = rotated[i]
                if ((v == null)) (ed)!!.remove(StoreData.CORRUPT_KEYS[i])
                else (ed)!!.putString(StoreData.CORRUPT_KEYS[i], v)
            }
            for (key in StoreData.PLAIN_CORRUPT_KEYS) (ed)!!.remove(key)
            true
        } catch (e: Throwable) { false }
    }
    /** Standalone-commit variant for blocked-save paths:
     *  preserve a corrupt legacy-plain blob encrypted, or
     *  leave it exactly where it is. Never writes readable. */
    private fun preservePlainCorruptEncrypted(plain: String?): Boolean {
        if ((plain == null)) return true
        var ed: SharedPreferences.Editor? = (sp)!!.edit()
        if (!preservePlainEncryptedInto(ed, plain)) return false
        return (ed)!!.commit()
    }
    /** Read a just-committed encrypted blob back from
     *  SharedPreferences and prove it decrypts to the exact
     *  original. In-memory decrypt of the value we meant to
     *  write is not proof the persisted copy is usable. */
    private fun verifiedEncryptedCopy(key: String?,
            expectedPlain: String?): Boolean {
        return try {
            var stored: String? = getStr(key, null)
            stored != null && expectedPlain != null
                && expectedPlain.equals(decrypt(stored))
        } catch (ignored: Throwable) { false }
    }
    /** Preserve a richer/dropped-record legacy plain blob in
     *  the encrypted corrupt generations and verify the
     *  persisted copy before the caller deletes dataPlain.
     *  False leaves dataPlain untouched. */
    private fun preserveRicherPlainVerified(
            surviving: StoreData.Data?): Boolean {
        var plain: String? = getStr("dataPlain", null)
        if ((plain == null)) return true
        var decoded: StoreData.Data? = StoreData.decode(plain)
        if (!(((decoded)!!.droppedRecords > 0)
            || StoreData.userRecordCount(decoded)
                > StoreData.userRecordCount(surviving))) {
            return true
        }
        var ed: SharedPreferences.Editor? = (sp)!!.edit()
        if (!preservePlainEncryptedInto(ed, plain)) return false
        if (!(ed)!!.commit()) return false
        return StoreData.CORRUPT_KEYS.any {
            verifiedEncryptedCopy(it, plain)
        }
    }
    /** Delete legacy readable keys only after any richer
     *  plain content is preserved encrypted and verified;
     *  the deletion commit result is checked. */
    private fun deleteLegacyPlainVerified(
            surviving: StoreData.Data?): Boolean {
        if (!preserveRicherPlainVerified(surviving)) return false
        var delEd: SharedPreferences.Editor? = (sp)!!.edit()
        if (!preserveLegacyInto(delEd)) return false
        (delEd)!!.remove("dataPlain")
        (delEd)!!.remove("profiles")
        (delEd)!!.remove("subUrl")
        return (delEd)!!.commit()
    }
    /** Two-phase legacy migration (vc30800): commit the
     *  encrypted copy WITHOUT deleting dataPlain, check the
     *  commit, read the persisted blob back and decrypt it
     *  against the exact original, and only then delete
     *  dataPlain in a separate checked commit. Any failure
     *  preserves the data and the degraded state; the next
     *  open retries. Future-version/corrupt plain data is
     *  filtered by the caller and never touched here. */
    private fun migrateLegacyPlainTwoPhase(
            plainMig: String?): Boolean {
        if ((plainMig == null)) return false
        return try {
            var migEd: SharedPreferences.Editor? = (sp)!!.edit()
            if (!preservePlainEncryptedInto(migEd, null)) {
                false
            } else {
                (migEd)!!.putString("dataEnc", encrypt(plainMig))
                (migEd)!!.putInt("schemaVersion", 2)
                if (!(migEd)!!.commit()) {
                    false
                } else if (!verifiedEncryptedCopy(
                        "dataEnc", plainMig)) {
                    false
                } else {
                    var delEd: SharedPreferences.Editor? =
                        (sp)!!.edit()
                    (delEd)!!.remove("dataPlain")
                    (delEd)!!.remove("degradedStatus")
                    (delEd)!!.putInt("schemaVersion", 2)
                    (delEd)!!.commit()
                }
            }
        } catch (ignored: Throwable) { false }
    }
    private fun migrateIfNeeded() {
        // Readable legacy preserved/secret copies migrate to
        // their encrypted keys first (plaintext removed only
        // in the same commit); failure leaves them read-only.
        try {
            migrateLegacyPlaintextEncrypted()
        } catch (ignored: Throwable) {
        }
        if (((sp)!!.contains("dataEnc") || (sp)!!.contains("dataPlain"))) {
            if (((sp)!!.contains("dataEnc") && ((((sp)!!.contains("dataPlain") || (sp)!!.contains("profiles")) || (sp)!!.contains("subUrl"))))) {
                // Delete plaintext/legacy only after dataEnc proves
                // healthy (decrypt+decode, not corrupt/future): if the
                // encrypted blob is broken, plaintext may be the only
                // recoverable copy (audit v2.25).
                var healthy: Boolean = false
                var json: String? = null
                try {
                    json = decrypt(getStr("dataEnc", ""))
                    var encData: StoreData.Data? = StoreData.decode(json)
                    healthy = ((!(StoreData.isCorrupt(json)) && !(StoreData.isFutureVersion(json))) && ((encData)!!.droppedRecords == 0))
                    // Partial migration (audit v3.02): dataEnc
                    // decoding cleanly is not enough — if the
                    // legacy/plain original held records the
                    // migration dropped (or more records than
                    // dataEnc), deleting it destroys the only
                    // complete copy.
                    if (healthy && (sp)!!.contains("profiles")) {
                        var legacy0: StoreData.Data? = StoreData.migrateLegacy(
                            getStr("profiles", "[]"), getStr("subUrl", ""),
                            getStr("selected", ""))
                        healthy = StoreData.legacyCleanupSafe(encData, legacy0)
                    }
                    if (healthy && (sp)!!.contains("dataPlain")) {
                        var plain0: String? = getStr("dataPlain", null)
                        healthy = plain0 != null
                            && !StoreData.isCorrupt(plain0)
                            && StoreData.legacyCleanupSafe(
                                encData, StoreData.decode(plain0))
                    }
                } catch (ignored: Throwable) {
                    healthy = false
                }
                if (healthy) {
                    // Map legacy selected id first: deleting
                    // "profiles" before the mapping below made the
                    // mapping unreachable and left a dead selected
                    // id (audit v2.30).
                    if (((getInt("schemaVersion", 0) < 2) && (sp)!!.contains("profiles"))) {
                        var legacy: StoreData.Data? = StoreData.migrateLegacy(getStr("profiles", "[]"), getStr("subUrl", ""), getStr("selected", ""))
                        if (!(((legacy)!!.selectedId)!!.isEmpty())) {
                            (((sp)!!.edit())!!.putString("selected", (legacy)!!.selectedId))!!.commit()
                        }
                    }
                    // Delete the readable copy only after any
                    // richer plain content was preserved
                    // encrypted, committed, read back and
                    // verified; deletion is a separate checked
                    // commit (vc30800 two-phase migration).
                    deleteLegacyPlainVerified(StoreData.decode(json))
                }
            }
            if (!(sp)!!.contains("dataEnc") && (sp)!!.contains("dataPlain")) {
                // Legacy readable primary migration: encrypt the
                // exact stored JSON (dropped records included)
                // into dataEnc, verify the persisted encrypted
                // copy by read-back/decrypt, and only then
                // remove dataPlain in a separate checked commit
                // (vc30800 two-phase migration). Future-version
                // data is untouched. If encryption, commit or
                // verification fails, dataPlain is preserved:
                // degraded/read-only plaintext-legacy, retried
                // on the next open.
                var plainMig: String? = getStr("dataPlain", null)
                if ((plainMig != null)
                    && !StoreData.isCorrupt(plainMig)
                    && !StoreData.isFutureVersion(plainMig)) {
                    migrateLegacyPlainTwoPhase(plainMig)
                }
            }
            // A surviving dataPlain means migration/deletion
            // did not complete: report degraded plaintext-
            // legacy even when a dataEnc copy now exists, so
            // the readable remainder is never masked as clean
            // keystore storage.
            encryptionStatus = (if ((sp)!!.contains("dataPlain"))
                "plaintext-legacy"
                else if ((sp)!!.contains("dataEnc")) "keystore"
                else encryptionStatus)
            // A previous build may have written the v2 blob but left
            // the legacy selected id (old hashCode format) behind:
            // map it once so the user's station stays selected.
            if (((getInt("schemaVersion", 0) < 2) && (sp)!!.contains("profiles"))) {
                var cur: StoreData.Data? = loadData()
                // Schema flag only after a HEALTHY load (audit
                // v3.04 third pass): stamping v2 over a degraded
                // view made the migration unretryable.
                if (StoreData.isDegradedStatus(encryptionStatus)
                    || "future-version".equals(encryptionStatus)
                    || "decrypt-failed".equals(encryptionStatus)) {
                    return
                }
                var selectedOk: Boolean = false
                __loop3@ for (p in ((cur)!!.profiles)!!) {
                    if (((p)!!.id)!!.equals(getSelectedId())) {
                        selectedOk = true
                    }
                }
                if (!(selectedOk)) {
                    var legacy: StoreData.Data? = StoreData.migrateLegacy(getStr("profiles", "[]"), getStr("subUrl", ""), getStr("selected", ""))
                    if (!(((legacy)!!.selectedId)!!.isEmpty())) {
                        ((((sp)!!.edit())!!.putString("selected", (legacy)!!.selectedId))!!.putInt("schemaVersion", 2))!!.commit()
                        return
                    }
                }
                (((sp)!!.edit())!!.putInt("schemaVersion", 2))!!.commit()
            }
            return
        }
        var legacyProfiles: String? = getStr("profiles", null)
        if ((legacyProfiles == null)) {
            (((sp)!!.edit())!!.putInt("schemaVersion", 2))!!.commit()
            return
        }
        var d: StoreData.Data? = StoreData.migrateLegacy(legacyProfiles, getStr("subUrl", ""), getStr("selected", ""))
        var migratedDropped: Int = (d)!!.droppedRecords
        if (saveData(d)) {
            var e: SharedPreferences.Editor? = (sp)!!.edit()
            // Partial migration (audit v3.02): dropped legacy
            // records keep the original keys and schema < 2 so
            // a later build can retry; only a complete
            // migration deletes the original.
            if (migratedDropped == 0) {
                (e)!!.putInt("schemaVersion", 2)
            }
            if (!(((d)!!.selectedId)!!.isEmpty())) {
                (e)!!.putString("selected", (d)!!.selectedId)
            }
            if ((sp)!!.contains("dataEnc") && migratedDropped == 0) {
                // Only drop legacy keys once encrypted copy exists;
                // plaintext fallback keeps legacy as backup.
                ((e)!!.remove("profiles"))!!.remove("subUrl")
            }
            (e)!!.commit()
        }
    }
    // If save failed, legacy keys stay untouched for a later retry
    // and loadData() serves the migrated data in memory meanwhile.
    // ---------------------------------------------------------------- crypto
    private fun key(): SecretKey? {
        // Serialized (audit v2.71): two first-run threads generating
        // under the same alias would overwrite each other's key and
        // make the first blob undecryptable. Reentrant with the
        // saveData lock.
        synchronized((CACHE_LOCK)!!) {
            var ks: KeyStore? = KeyStore.getInstance("AndroidKeyStore")
            (ks)!!.load(null)
            if ((ks)!!.containsAlias(KEY_ALIAS)) {
                return ((((ks)!!.getEntry(KEY_ALIAS, null)) as KeyStore.SecretKeyEntry?))!!.getSecretKey()
            }
            // P0 (v3.02, ali pc 37a5a6f8): alias missing while an
            // encrypted blob exists = key lost (restore/reinstall/
            // keystore reset). Generating a fresh key here makes
            // decrypt fail and lets the next save encrypt an
            // empty/stale view over the real data, bypassing the
            // anti-wipe guard. Refuse: blob stays untouched,
            // status reports decrypt-failed, backup is kept.
            if ((sp)!!.contains("dataEnc") || (sp)!!.contains("dataEncBackup")
                    || (sp)!!.contains("dataEncPrev") || (sp)!!.contains("dataEncCorrupt")
                    || (sp)!!.contains("proxyUserEnc") || (sp)!!.contains("proxyPassEnc")
                    || (sp)!!.contains("profilesLegacyPreservedEnc")
                    || (sp)!!.contains("subUrlLegacyPreservedEnc")
                    || (sp)!!.contains("dataPlainBackupLegacyEnc")
                    || anyGenerationBlob()) {
                throw IllegalStateException("store key alias missing; encrypted data preserved")
            }
            var gen: KeyGenerator? = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            (gen)!!.`init`((((KeyGenParameterSpec.Builder(KEY_ALIAS, (KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)).setBlockModes(KeyProperties.BLOCK_MODE_GCM))!!.setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE))!!.setKeySize(256))!!.build())
            return (gen)!!.generateKey()
        }
    }
    private fun encrypt(plain: String?): String? {
        var cipher: Cipher? = Cipher.getInstance("AES/GCM/NoPadding")
        (cipher)!!.`init`(Cipher.ENCRYPT_MODE, key())
        var iv: ByteArray? = (cipher)!!.getIV()
        var ct: ByteArray? = (cipher)!!.doFinal((plain)!!.toByteArray(StandardCharsets.UTF_8))
        var blob: ByteArray? = ByteArray(((iv)!!.size + (ct)!!.size))
        System.arraycopy(iv, 0, blob, 0, (iv)!!.size)
        System.arraycopy(ct, 0, blob, (iv)!!.size, (ct)!!.size)
        return Base64.encodeToString(blob, Base64.NO_WRAP)
    }
    private fun decrypt(encoded: String?): String? {
        var blob: ByteArray? = Base64.decode(encoded, Base64.NO_WRAP)
        var cipher: Cipher? = Cipher.getInstance("AES/GCM/NoPadding")
        // GCM IV generated by AndroidKeyStore is 12 bytes.
        (cipher)!!.`init`(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, blob, 0, 12))
        return String(((cipher)!!.doFinal(blob, 12, ((blob)!!.size - 12)))!!, StandardCharsets.UTF_8)
    }
    // ------------------------------------------------------------------ data
    /** Returns a deep copy: the cached instance is never shared, so
         *  one screen/service mutating its copy cannot rewrite another
         *  reader's data or make a failed save look saved. */
    open fun loadData(): StoreData.Data? {
        synchronized((CACHE_LOCK)!!) {
            try {
                var enc: String? = getStr("dataEnc", null)
                if ((enc != null)) {
                    if (((cachedData != null) && (enc)!!.equals(cachedRaw))) {
                        if (cachedStatus != null) encryptionStatus = cachedStatus
                        return (cachedData)!!.copy()
                    }
                    var json: String? = null
                    var d: StoreData.Data? = null
                    var encBad: Boolean = false
                    try {
                        json = decrypt(enc)
                        d = StoreData.decode(json)
                        encBad = (!((d)!!.futureVersion) && StoreData.isCorrupt(json))
                    } catch (e: Throwable) {
                        encBad = true
                    }
                    if (!(encBad) && !(d)!!.futureVersion
                        && !StoreData.hasUserContent(d)) {
                        // Empty healthy main hiding a richer
                        // recovery copy (audit v3.04): serve the
                        // recovery choice instead of cementing
                        // emptiness on the next autosave.
                        var rec304: Pair<Int, StoreData.Data?> =
                            recoveryChoice(json, slotGen("dataGenEnc"))
                        var rec303: StoreData.Data? = rec304.second
                        if (rec304.first > 0
                            && StoreData.hasUserContent(rec303)
                            && StoreData.richerRecovery(d, rec303)) {
                            encryptionStatus = "restored-backup"
                            healRecovered(rec304.second)
                            cachedStatus = encryptionStatus
                            cachedData = rec304.second
                            cachedRaw = getStr("dataEnc", null)
                            return (rec304.second)!!.copy()
                        }
                    }
                    if (!(encBad)) {
                        encryptionStatus = (if ((d)!!.futureVersion) "future-version" else "keystore")
                        cachedStatus = encryptionStatus
                        // First healthy open after upgrade creates
                        // the recovery snapshot immediately.
                        if (!(d)!!.futureVersion) writeSnapshot(json, d)
                        cachedData = d
                        cachedRaw = enc
                        return (d)!!.copy()
                    }
                    // Corrupt enc + healthy plain: serve the plain
                    // copy instead of empty (audit v2.26). The bad
                    // enc blob is preserved on the next save.
                    var plain0: String? = getStr("dataPlain", null)
                    if ((((plain0 != null) && !(StoreData.isCorrupt(plain0))) && !(StoreData.isFutureVersion(plain0)))
                        && recoveryChoice(plain0, slotGen("dataGenPlain")).first == 0) {
                        var pd: StoreData.Data? = StoreData.decode(plain0)
                        encryptionStatus = "corrupt"
                        // Heal like the snapshot path: preserve
                        // the corrupt blob, re-encrypt the
                        // recovery view so a background autosave
                        // cannot cement it over the only copy.
                        healRecovered(pd)
                        cachedStatus = encryptionStatus
                        cachedData = pd
                        cachedRaw = getStr("dataEnc", null)
                        return (pd)!!.copy()
                    }
                    // Previous-healthy slot (P0 data loss after
                    // update): if the current blob cannot be read,
                    // serve the last healthy blob instead of an
                    // empty app whose next save overwrites everything.
                    var prev: String? = getStr("dataEncPrev", null)
                    if ((prev != null) && !(prev)!!.equals(enc)) {
                        try {
                            var prevJson: String? = decrypt(prev)
                            if (!(StoreData.isCorrupt(prevJson)) && !(StoreData.isFutureVersion(prevJson))
                                && recoveryChoice(prevJson, slotGen("dataGenPrev")).first == 0) {
                                var prevData: StoreData.Data? = StoreData.decode(prevJson)
                                encryptionStatus = "recovered-prev"
                                healRecovered(prevData)
                                cachedStatus = encryptionStatus
                                cachedData = prevData
                                cachedRaw = getStr("dataEnc", null)
                                return (prevData)!!.copy()
                            }
                        } catch (ignored: Throwable) {
                        }
                    }
                    var bak295: StoreData.Data? = loadBackupData()
                    if ((bak295 != null) && StoreData.hasUserContent(bak295)) {
                        encryptionStatus = "restored-backup"
                        healRecovered(bak295)
                        cachedStatus = encryptionStatus
                        cachedData = bak295
                        cachedRaw = getStr("dataEnc", null)
                        return (bak295)!!.copy()
                    }
                    var snap302: StoreData.Data? =
                        if (bak295 == null) loadSnapshotData() else null
                    if ((snap302 != null) && StoreData.hasUserContent(snap302)) {
                        encryptionStatus = "restored-backup"
                        healRecovered(snap302)
                        cachedStatus = encryptionStatus
                        cachedData = snap302
                        cachedRaw = getStr("dataEnc", null)
                        return (snap302)!!.copy()
                    }
                    encryptionStatus = "decrypt-failed"
                    cachedStatus = encryptionStatus
                    cachedData = null
                    cachedRaw = null
                    return StoreData.Data()
                }
                var plain: String? = getStr("dataPlain", null)
                if ((plain != null)) {
                    if (((cachedData != null) && (plain)!!.equals(cachedRaw))) {
                        if (cachedStatus != null) encryptionStatus = cachedStatus
                        return (cachedData)!!.copy()
                    }
                    var d: StoreData.Data? = StoreData.decode(plain)
                    // Empty/corrupt plain must not hide a richer
                    // encrypted recovery copy (audit v3.02).
                    if ((!((d)!!.futureVersion) && !(StoreData.hasUserContent(d))
                        && recoveryChoice(plain, slotGen("dataGenPlain")).first > 0)) {
                        var recPlain: StoreData.Data? =
                            recoveryChoice(plain, slotGen("dataGenPlain")).second
                        encryptionStatus = "restored-backup"
                        healRecovered(recPlain)
                        cachedStatus = encryptionStatus
                        cachedData = recPlain
                        cachedRaw = getStr("dataEnc", null)
                        return (recPlain)!!.copy()
                    }
                    if (!(d)!!.futureVersion && StoreData.isCorrupt(plain)) {
                        var rec302: StoreData.Data? = loadBackupData()
                        if (rec302 == null) {
                            rec302 = loadSnapshotData()
                        }
                        if ((rec302 != null) && StoreData.hasUserContent(rec302)) {
                            encryptionStatus = "restored-backup"
                            healRecovered(rec302)
                            cachedStatus = encryptionStatus
                            cachedData = rec302
                            cachedRaw = getStr("dataEnc", null)
                            return (rec302)!!.copy()
                        }
                    }
                    encryptionStatus = (if ((d)!!.futureVersion) "future-version" else (if (StoreData.isCorrupt(plain)) "corrupt" else "plaintext-legacy"))
                    cachedStatus = encryptionStatus
                    cachedData = d
                    cachedRaw = plain
                    return (d)!!.copy()
                }
            } catch (e: Throwable) {
                var rec302: StoreData.Data? = null
                try { rec302 = loadBackupData() } catch (ignored: Throwable) { }
                if (rec302 == null) {
                    try { rec302 = loadSnapshotData() } catch (ignored: Throwable) { }
                }
                if ((rec302 != null) && StoreData.hasUserContent(rec302)) {
                    encryptionStatus = "restored-backup"
                    healRecovered(rec302)
                    cachedStatus = encryptionStatus
                    cachedData = rec302
                    cachedRaw = getStr("dataEnc", null)
                    return (rec302)!!.copy()
                }
                encryptionStatus = "decrypt-failed"
                cachedStatus = encryptionStatus
                cachedData = null
                cachedRaw = null
                return StoreData.Data()
            }
            // Enc missing but backup survives (qa v3.03): main
            // blob absent but a rotated copy survives (partial
            // wipe/update): serve it instead of an empty app
            // whose first save would delete the last copy.
            var bak303: StoreData.Data? = loadBackupData()
            var recoveredAbsent: StoreData.Data? = bak303
            if ((recoveredAbsent != null) && StoreData.hasUserContent(recoveredAbsent)) {
                encryptionStatus = "restored-backup"
                healRecovered(recoveredAbsent)
                cachedStatus = encryptionStatus
                cachedData = recoveredAbsent
                cachedRaw = getStr("dataEnc", null)
                return (recoveredAbsent)!!.copy()
            }
            var orphan302: StoreData.Data? = loadBackupData()
            if (orphan302 == null) {
                orphan302 = loadSnapshotData()
            }
            if ((orphan302 != null) && StoreData.hasUserContent(orphan302)) {
                encryptionStatus = "restored-backup"
                healRecovered(orphan302)
                cachedStatus = encryptionStatus
                cachedData = orphan302
                cachedRaw = getStr("dataEnc", null)
                return (orphan302)!!.copy()
            }
            // No v2 blob yet: if legacy data exists (migration save
            // failed earlier), serve it migrated in memory instead of
            // showing an empty app after an update.
            var legacy: String? = getStr("profiles", null)
            if ((legacy != null)) {
                encryptionStatus = "legacy-pending"
                return StoreData.migrateLegacy(legacy, getStr("subUrl", ""), getStr("selected", ""))
            }
            return StoreData.Data()
        }
    }
    /** Atomic read-modify-write under the process-wide lock:
         *  fetcher merges and UI edits can no longer lose each
         *  other's changes between loadData and saveData (v2.33).
         *  The function mutates the fresh copy and returns whether
         *  to persist it. */
    /** Autosave (fetcher/background): degraded view is fully
     *  read-only for these (audit v3.04). */
    open fun updateDataAutosave(fn: java.util.function.Function<StoreData.Data?, Boolean?>?): Boolean {
        return updateData(fn, false)
    }
    /** Background autosave (free/subscription fetch, ping
     *  flush): blocked from cementing a degraded recovery
     *  view over a present unreadable main blob (qa v3.02). */
    open fun updateDataBackground(fn: java.util.function.Function<StoreData.Data?, Boolean?>?): Boolean {
        synchronized((CACHE_LOCK)!!) {
            backgroundSave = true
            try {
                return updateData(fn, false)
            } finally {
                backgroundSave = false
            }
        }
    }
    open fun updateData(fn: java.util.function.Function<StoreData.Data?, Boolean?>?): Boolean {
        return updateData(fn, true)
    }
    open fun updateData(fn: java.util.function.Function<StoreData.Data?, Boolean?>?,
                        explicitUser: Boolean): Boolean {
        synchronized((CACHE_LOCK)!!) {
            var d: StoreData.Data? = loadData()
            // Selected-id side effect rollback (audit v3.02 +
            // qa v3.04 deferred pending selection): callers
            // setSelectedId() inside fn; if fn declines or the
            // save fails, selection must not point at a
            // profile that was never persisted.
            var prevSelected: String? = getSelectedId()
            var selectedBefore: String? = prevSelected
            fun rollbackSelected() {
                if (!hasPendingSelected) restoreSelected(selectedBefore)
                else if ((cachedData != null)) {
                    (cachedData)!!.selectedId = prevSelected
                }
            }
            var outermost: Boolean = (dataTxnDepth == 0)
            dataTxnDepth++
            try {
                var persist: Boolean? = (fn)!!.apply(d)
                if (((persist == null) || !(persist))) {
                    rollbackSelected()
                    return false
                }
                var ok: Boolean = saveData(d, explicitUser)
                if (!ok) rollbackSelected()
                if (outermost && ok && hasPendingSelected
                        && !pendingSelectedCommitted) {
                    commitSelectedId(pendingSelectedId)
                } else if (outermost && ok && hasPendingSelected
                        && pendingSelectedCommitted
                        && (cachedData != null)) {
                    (cachedData)!!.selectedId = pendingSelectedId
                }
                return ok
            } catch (t: Throwable) {
                rollbackSelected()
                throw t
            } finally {
                dataTxnDepth--
                if (outermost) {
                    hasPendingSelected = false
                    pendingSelectedId = null
                    pendingSelectedCommitted = false
                }
            }
        }
    }
    /** Commit selected id, then mirror into cache (qa v3.04). */
    private fun commitSelectedId(id: String?): Boolean {
        var ok: Boolean = try {
            (((sp)!!.edit())!!.putString("selected", id))!!.commit()
        } catch (t: Throwable) { false }
        if ((ok && (cachedData != null))) {
            (cachedData)!!.selectedId = id
        }
        if (ok) try { snapshotSettings() } catch (ignored: Throwable) { }
        return ok
    }
    private fun restoreSelected(id: String?) {
        try {
            if (!((id ?: "").equals(getSelectedId() ?: ""))) {
                (((sp)!!.edit())!!.putString("selected", id))!!.commit()
            }
            if (cachedData != null) (cachedData)!!.selectedId = id
        } catch (ignored: Throwable) {
        }
    }
    open fun saveData(d: StoreData.Data?): Boolean {
        return saveData(d, true)
    }
    open fun saveDataAutosave(d: StoreData.Data?): Boolean {
        return saveData(d, false)
    }
    open fun saveData(d: StoreData.Data?, explicitUser: Boolean): Boolean {
        if ((d == null)) {
            return false
        }
        synchronized((CACHE_LOCK)!!) {
            var ok: Boolean = saveDataLocked(d, explicitUser)
            if (ok) {
                // The saved blob is the clean view; the corrupt
                // original was already preserved. Keeping
                // droppedRecords in the cache made the next
                // save overwrite the preserved corrupt blob and
                // blocked backup export (audit v2.76).
                (d)!!.droppedRecords = 0
                cachedData = (d)!!.copy()
                cachedStatus = encryptionStatus
                var enc: String? = getStr("dataEnc", null)
                cachedRaw = (if ((enc != null)) enc else getStr("dataPlain", null))
            } else {
                cachedData = null
                cachedRaw = null
                // Keep degraded status across a failed save
                // (qa 9f92f720): clearing it made the next
                // empty save look healthy and delete backups.
                cachedStatus = if (StoreData.isDegradedStatus(encryptionStatus))
                    encryptionStatus else cachedStatus
                persistDegraded304(cachedStatus)
            }
            return ok
        }
    }
    private fun saveDataLocked(d: StoreData.Data?,
                               explicitUser: Boolean): Boolean {
        // A blob from a newer schema is preserved as-is: this build
        // must never downgrade/overwrite it with its empty view.
        if ((d)!!.futureVersion) {
            encryptionStatus = "future-version"
            return false
        }
        if ((StoreData.overCapSection(d) != null)) {
            encryptionStatus = "too-large"
            return false
        }
        // P0 (qa v3.04): probe the stored primary itself; a
        // fresh instance that never loaded cannot bypass the
        // read-only degraded block. Union with work heal: if
        // the primary is healthy again (healed recovery copy
        // already promoted), routine saves proceed; while the
        // primary itself is unreadable they never overwrite
        // it. Explicit import/recovery are the repair paths.
        var primaryDegraded304: String? = primaryDegradedStatus()
        if (("future-version" == primaryDegraded304)) {
            encryptionStatus = "future-version"
            return false
        }
        if (StoreData.saveBlockedDegraded(encryptionStatus,
                cachedStatus, primaryDegraded304 != null)) {
            // Preserve only the unreadable raw itself: copying
            // a healthy serving copy into corrupt generations
            // would push a distinct corrupt blob out.
            if ((primaryDegraded304 != null)) {
                preserveCorruptGenerations(StoreData.CORRUPT_KEYS,
                    getStr("dataEnc", null))
            }
            var plain304: String? = getStr("dataPlain", null)
            if ((plain304 != null) && StoreData.isCorrupt(plain304)) {
                preservePlainCorruptEncrypted(plain304)
            }
            if (!StoreData.isReadOnlyDegradedStatus(encryptionStatus)) {
                encryptionStatus = primaryDegraded304
                    ?: cachedStatus ?: "degraded-readonly"
            }
            persistDegraded304(encryptionStatus)
            return false
        }
        // Decode truncated something (caps/oversize params) in
        // an otherwise readable blob: preserve the raw blob in
        // corrupt generations before this save rewrites only
        // the truncated view (audit v2.23, generations v3.04).
        if (((d)!!.droppedRecords > 0)) {
            // Only the primary source of the truncated view.
            var enc304: String? = getStr("dataEnc", null)
            var preserved304: Boolean = if ((enc304 != null)) {
                preserveCorruptGenerations(StoreData.CORRUPT_KEYS, enc304)
            } else {
                preservePlainCorruptEncrypted(getStr("dataPlain", null))
            }
            if (!preserved304) return false
        }
        // A stale corrupt plaintext leftover beside a healthy
        // encrypted primary is preserved before the save below
        // removes it (v3.04).
        var stalePlain304: String? = getStr("dataPlain", null)
        if ((stalePlain304 != null)
                && StoreData.isCorrupt(stalePlain304)
                && (getStr("dataEnc", null) != null)) {
            if (!preservePlainCorruptEncrypted(stalePlain304)) {
                return false
            }
        }
        // Never silently destroy a corrupt/undecryptable blob, even
        // when this instance never loaded it (audit fix).
        var corrupt: Boolean = (("decrypt-failed".equals(encryptionStatus) || "corrupt".equals(encryptionStatus)) || ((d)!!.droppedRecords > 0))
        // Decode truncated something (caps/oversize params):
        // preserve the raw blob before this save rewrites
        // only the truncated view (audit v2.23).
        run {
            var plain: String? = getStr("dataPlain", null)
            if (((plain != null) && StoreData.isFutureVersion(plain))) {
                encryptionStatus = "future-version"
                return false
            }
            if (((plain != null) && StoreData.isCorrupt(plain))) {
                corrupt = true
            }
            var enc0: String? = getStr("dataEnc", null)
            if ((enc0 != null)) {
                try {
                    var json0: String? = decrypt(enc0)
                    if (StoreData.isFutureVersion(json0)) {
                        encryptionStatus = "future-version"
                        return false
                    }
                    if (StoreData.isCorrupt(json0)) {
                        corrupt = true
                    }
                } catch (e: Exception) {
                    corrupt = true
                }
            }
        }
        if (corrupt) {
            // Corrupt generations (qa v3.04): distinct blobs
            // shift down; never overwrite the only preserved
            // copy. Richer-candidate rule kept for generation 1
            // via rotatedGenerations no-op on duplicates.
            if (!preserveCorruptGenerations(StoreData.CORRUPT_KEYS,
                    getStr("dataEnc", null))) return false
            var plain: String? = getStr("dataPlain", null)
            if ((plain != null) && StoreData.isCorrupt(plain)) {
                // Corrupt readable blob is preserved encrypted
                // only (no-plaintext): never copied readable.
                if (!preservePlainCorruptEncrypted(plain)) {
                    return false
                }
            }
        }
        // Read-only after failed load (P0 v3.02): any stored
        // blob + failed load blocks every automatic save until
        // recovery/user decision; explicit backup import uses
        // its own confirmed path, never this one.
        run {
            var storedBlob: Boolean = getStr("dataEnc", null) != null
                || getStr("dataPlain", null) != null
                || getStr("dataEncPrev", null) != null
                || getStr("dataEncBackup", null) != null
                || (backupSp)!!.getString("dataSnapEnc", null) != null
            // Degraded recovery view too (audit v3.02): a
            // background autosave of a restored-backup /
            // recovered-prev view must not cement it over the
            // stored blob unless it holds at least the
            // recovered records.
            var loadBad302: Boolean = StoreData.isDegradedStatus(encryptionStatus)
                || StoreData.isDegradedStatus(cachedStatus)
            var existing302: StoreData.Data? =
                if (loadBad302) richestReadableData() else null
            if (StoreData.saveBlockedAfterFailedLoad(
                    loadBad302, storedBlob, existing302, d,
                    explicitUser)) {
                encryptionStatus = "wipe-blocked"
                return false
            }
        }
        // Anti-wipe guard (v2.95): never persist an empty view
        // over stored user content when the load that produced
        // it failed or dropped records. Healthy user delete-all
        // still works.
        var existingData: StoreData.Data? = null
        var loadBadData: Boolean = false
        run {
            var existing295: StoreData.Data? = null
            var unreadableBlob295: Boolean = false
            try {
                var encE: String? = getStr("dataEnc", null)
                var plainE: String? = getStr("dataPlain", null)
                existing295 = (if ((encE != null)) StoreData.decode(decrypt(encE))
                    else (if ((plainE != null)) StoreData.decode(plainE) else loadBackupData()))
                // Encrypted blob present but decodes to nothing
                // readable (corrupt): treat like unreadable.
                if ((encE != null) && existing295 != null
                    && StoreData.isCorrupt(decrypt(encE))) {
                    unreadableBlob295 = true
                }
            } catch (e: Throwable) {
                unreadableBlob295 = (getStr("dataEnc", null) != null
                    || getStr("dataEncBackup", null) != null
                    || getStr("dataEncPrev", null) != null)
                existing295 = loadBackupData()
                if (existing295 == null) {
                    var snap302: StoreData.Data? = loadSnapshotData()
                    if ((snap302 != null)
                        && StoreData.hasUserContent(snap302)) {
                        existing295 = snap302
                    }
                }
            }
            var loadBad295: Boolean = (StoreData.isDegradedStatus(encryptionStatus)
                || StoreData.isDegradedStatus(cachedStatus))
            // Failed view is read-only (P0 a4f27ff2, v3.02):
            // an autosave of an empty degraded view is blocked
            // even when the stored blob itself is undecryptable
            // (existing==null), so it can never cement emptiness.
            // qa v3.02: also when this instance never loaded and
            // the stored blob is unreadable (existing==null while
            // an encrypted blob exists), an empty save must not
            // cement emptiness over the preserved blob/backup.
            // Anti-wipe basis is the richest readable copy
            // (qa v3.03): a poorer main must not hide records
            // the backup still holds.
            var bakGuard303: StoreData.Data? = loadBackupData()
            if (StoreData.userCoreCount(bakGuard303)
                    > StoreData.userCoreCount(existing295)) {
                existing295 = bakGuard303
            }
            var storedBlob303: Boolean = getStr("dataEnc", null) != null
                || getStr("dataEncBackup", null) != null
                || getStr("dataEncCorrupt", null) != null
            var userRecords303: Int = ((d)!!.profiles?.size ?: 0)
                + ((d)!!.subscriptions?.size ?: 0)
                + ((d)!!.rules?.size ?: 0)
            if ((StoreData.emptySaveBlocked(loadBad295, d, unreadableBlob295)
                || (loadBad295 && existing295 == null && storedBlob303 && userRecords303 == 0)
                || StoreData.saveWouldWipe(existing295, d, loadBad295))) {
                encryptionStatus = "wipe-blocked"
                return false
            }
            existingData = existing295
            loadBadData = loadBad295
            if ((backgroundSave && StoreData.backgroundSaveBlocked(
                    if ((StoreData.isDegradedStatus(encryptionStatus)))
                        encryptionStatus else cachedStatus,
                    (getStr("dataEnc", null) != null)
                        || (getStr("dataPlain", null) != null)))) {
                return false
            }
        }
        // Over-cap lists must fail loudly, never encode-truncate
        // and report success (audit v3.02).
        if (StoreData.overCapCount(d) > 0) {
            encryptionStatus = "too-large"
            return false
        }
        for (s in ((d)!!.subscriptions)!!) {
            if (StoreData.subscriptionFieldOverCap(s)) {
                encryptionStatus = "too-large"
                return false
            }
        }
        // Fresh generation stamp (audit v3.04 third pass).
        (d)!!.generation = nextGeneration(d)
        (d)!!.savedAtMs = System.currentTimeMillis()
        var json: String? = StoreData.encode(d)
        // Decode treats >16MiB as corrupt/empty: refuse the save
        // instead of writing data that vanishes on restart (v2.35).
        if (((json)!!.length > ((16 * 1024) * 1024))) {
            encryptionStatus = "too-large"
            return false
        }
        // Encode-decode roundtrip gate (qa v3.04): refuse
        // before any write instead of truncating on restart.
        // A pre-existing dropped record does not trap saves:
        // identity comparison still refuses real loss.
        if (!StoreData.roundtripOk(d, json)
                || !StoreData.roundTripOk(d)) {
            encryptionStatus = "roundtrip-failed"
            return false
        }
        try {
            var enc: String? = encrypt(json)
            encryptionStatus = "keystore"
            var ed295: SharedPreferences.Editor? = (((sp)!!.edit())!!.putString("dataEnc", enc))!!.putInt("schemaVersion", 2)
            (ed295)!!.putLong("dataGenEnc", (d)!!.generation)
            (ed295)!!.remove("degradedStatus")
            if (!preserveLegacyInto(ed295)) {
                // Dropped legacy records could not be preserved
                // encrypted: abort with "profiles"/"subUrl" and
                // any readable preserved copy untouched rather
                // than deleting the only copy.
                encryptionStatus = "keystore-error"
                return false
            }
            if (!preservePlainInto(ed295, d)) {
                // Richer legacy plain could not be preserved
                // encrypted: abort with dataPlain untouched
                // rather than deleting the only richer copy.
                encryptionStatus = "keystore-error"
                return false
            }
            if (hasPendingSelected) {
                (ed295)!!.putString("selected", pendingSelectedId)
            }
            // Readable originals removed only after the
            // encrypted preservation above succeeded in this
            // same commit (no-plaintext + no data loss).
            (ed295)!!.remove("dataPlain")
            if (!preserveLegacyOriginalsInto(ed295, d)) {
                encryptionStatus = "keystore-error"
                return false
            }
            // Rotate the outgoing blob into BOTH previous-healthy
            // slots (qa-fixed3 dataEncPrev + v2.95 dataEncBackup)
            // in the same commit, only if it still decrypts
            // cleanly and is not a future-version blob.
            var outgoing: String? = getStr("dataEnc", null)
            var outgoingData: StoreData.Data? = null
            if (((outgoing != null) && !(outgoing)!!.equals(enc))) {
                try {
                    var outJson: String? = decrypt(outgoing)
                    if (!(StoreData.isCorrupt(outJson)) && !(StoreData.isFutureVersion(outJson))) {
                        outgoingData = StoreData.decode(outJson)
                        // Empty outgoing must not rotate over a
                        // rich Prev slot (qa v3.03).
                        var prevGuard303: StoreData.Data? = null
                        try {
                            var pg: String? = getStr("dataEncPrev", null)
                            if (pg != null) prevGuard303 =
                                StoreData.decode(decrypt(pg))
                        } catch (ignored: Throwable) { }
                        if (StoreData.rotatePrevAllowed(
                                outgoingData, prevGuard303)) {
                            (ed295)!!.putString("dataEncPrev", outgoing)
                        }
                        (ed295)!!.putLong("dataGenPrev",
                            maxOf(outgoingData?.generation ?: 0L,
                                slotGen("dataGenEnc")))
                        if (StoreData.hasUserContent(outgoingData)) {
                            // Backup generations (qa v3.04) in
                            // the same commit; generation 1 is
                            // the historic dataEncBackup slot.
                            rotateBackupGenerations(ed295, outgoing,
                                outJson,
                                maxOf(outgoingData?.generation ?: 0L,
                                    slotGen("dataGenEnc")))
                        }
                    }
                } catch (ignored: Throwable) {
                }
            }
            if (StoreData.profilesDeletedAll(outgoingData, d,
                    StoreData.isDegradedStatus(cachedStatus))
                || StoreData.rotatedSlotsNeedScrub(existingData, d,
                    loadBadData || StoreData.isDegradedStatus(cachedStatus))) {
                // Delete-all-configs with subs/rules/free left
                // (audit v3.02): rotated slots get the NEW blob,
                // not the outgoing one, so deleted profiles
                // cannot resurrect from prev/backup/corrupt.
                // Scrub EVERY generation (reaudit 8): leaving
                // dataEncBackup2/3 or dataEncCorrupt2/3 let
                // deleted records resurrect on recovery.
                for (key in StoreData.BACKUP_KEYS) {
                    if (StoreData.hasUserContent(d)) {
                        (ed295)!!.putString(key, enc)
                    } else {
                        (ed295)!!.remove(key)
                    }
                }
                for (k in arrayOf("dataGenPrev", "dataGenBackup",
                        "dataGenBackup2", "dataGenBackup3")) {
                    if (StoreData.hasUserContent(d)) {
                        (ed295)!!.putLong(k, (d)!!.generation)
                    } else {
                        (ed295)!!.remove(k)
                    }
                }
                for (key in StoreData.CORRUPT_KEYS) {
                    (ed295)!!.remove(key)
                }
                for (key in StoreData.PLAIN_CORRUPT_KEYS) {
                    (ed295)!!.remove(key)
                }
            }
            if (StoreData.shouldClearBackup(d, StoreData.isDegradedStatus(cachedStatus))) {
                // Healthy delete-all (v3.02 + qa v3.02): neither
                // rotated slot (dataEncBackup/dataEncPrev) nor a
                // preserved corrupt blob may resurrect deleted
                // configs later.
                clearBackupGenerations(ed295)
                (ed295)!!.remove("dataGenBackup")
                (ed295)!!.remove("dataGenPrev")
            }
            // Snapshot only AFTER the main commit succeeds
            // (audit v3.04): writing it before let a failed/
            // torn main commit leave the snapshot holding data
            // that was never persisted as main, and an empty
            // pre-commit view could clear a richer snapshot.
            var saved295: Boolean = (ed295)!!.commit()
            if (saved295) {
                if (hasPendingSelected) pendingSelectedCommitted = true
                try { snapshotSettings() } catch (ignored: Throwable) { }
                writeSnapshot(json, d, StoreData.shouldClearBackup(
                    d, StoreData.isDegradedStatus(cachedStatus)))
            }
            return saved295
        } catch (e: Exception) {
            // Plaintext primary is removed: a Keystore failure
            // never downgrades to a readable blob, whether or
            // not an encrypted copy exists. Nothing was
            // committed (the editor above is discarded), the
            // stored primary/generations/selection stand, and
            // the store stays degraded/read-only until
            // encryption works again.
            encryptionStatus = "keystore-error"
            return false
        }
    }
    // ------------------------------------------------------- profile helpers
    open fun loadProfiles(): MutableList<Profile?>? {
        return (loadData())!!.profiles
    }
    /** Selected profile only (widget/tile refresh): copies one
         *  profile from the cache instead of deep-copying every
         *  profile/subscription/free-cache entry on each refresh. */
    open fun loadSelectedProfile(): Profile? {
        synchronized((CACHE_LOCK)!!) {
            var raw: String? = getStr("dataEnc", null)
            if ((raw == null)) {
                raw = getStr("dataPlain", null)
            }
            if ((((cachedData != null) && (raw != null)) && (raw)!!.equals(cachedRaw))) {
                var selId: String? = getSelectedId()
                var first: Profile? = null
                __loop4@ for (pr in ((cachedData)!!.profiles)!!) {
                    if ((pr == null)) {
                        continue@__loop4
                    }
                    if ((first == null)) {
                        first = pr
                    }
                    if ((((pr)!!.id != null) && ((pr)!!.id)!!.equals(selId))) {
                        return (pr)!!.copy()
                    }
                }
                // Same resolver as the uncached path (audit v2.30):
                // data.selectedId is a real selection too.
                __loop5@ for (pr in ((cachedData)!!.profiles)!!) {
                    if ((((pr != null) && ((pr)!!.id != null)) && ((pr)!!.id)!!.equals((cachedData)!!.selectedId))) {
                        return (pr)!!.copy()
                    }
                }
                var ever: Boolean = (((selId != null) && !((selId)!!.isEmpty())) || (((cachedData)!!.selectedId != null) && !(((cachedData)!!.selectedId)!!.isEmpty())))
                return (if ((ever || (first == null))) null else (first)!!.copy())
            }
        }
        var `data`: StoreData.Data? = loadData()
        var profiles: MutableList<Profile?>? = (`data`)!!.profiles
        var selId: String? = getSelectedId()
        __loop6@ for (pr in (profiles)!!) {
            if (((pr)!!.id)!!.equals(selId)) {
                return pr
            }
        }
        __loop7@ for (pr in (profiles)!!) {
            if (((pr)!!.id)!!.equals((`data`)!!.selectedId)) {
                return pr
            }
        }
        var ever: Boolean = (((selId != null) && !((selId)!!.isEmpty())) || (((`data`)!!.selectedId != null) && !(((`data`)!!.selectedId)!!.isEmpty())))
        return (if ((ever || (profiles)!!.isEmpty())) null else (profiles)!!.`get`(0))
    }
    open fun saveProfiles(list: MutableList<Profile?>?): Boolean {
        if (((list != null) && ((list)!!.size > StoreData.MAX_PROFILES))) {
            return false
        }
        // explicit, never silent truncate (v2.78)
        synchronized((CACHE_LOCK)!!) {
            var d: StoreData.Data? = loadData()
            (d)!!.profiles = (if ((list == null)) ArrayList<Profile?>() else ArrayList<Profile?>(list))
            // Blob selection follows the pref, never a stale copy
            // that widget/boot could connect instead (audit v2.38).
            (d)!!.selectedId = getSelectedId()
            return saveData(d)
        }
    }
    /** Free-config cache (separate from the user's own profiles). */
    open fun loadFreeProfiles(): MutableList<Profile?>? {
        return (loadData())!!.freeProfiles
    }
    open fun saveFreeProfiles(list: MutableList<Profile?>?): Boolean {
        if (((list != null) && ((list)!!.size > StoreData.MAX_FREE))) {
            return false
        }
        // encode cap (v2.79), never silent loss
        synchronized((CACHE_LOCK)!!) {
            var d: StoreData.Data? = loadData()
            (d)!!.freeProfiles = (if ((list == null)) ArrayList<Profile?>() else ArrayList<Profile?>(list))
            return saveData(d)
        }
    }
    open fun loadSubscriptions(): MutableList<Subscription?>? {
        return (loadData())!!.subscriptions
    }
    open fun saveSubscriptions(subs: MutableList<Subscription?>?): Boolean {
        if (((subs != null) && ((subs)!!.size > StoreData.MAX_SUBSCRIPTIONS))) {
            return false
        }
        if (subs != null) {
            for (s in subs) {
                if (StoreData.subscriptionFieldOverCap(s)) return false
            }
        }
        synchronized((CACHE_LOCK)!!) {
            var d: StoreData.Data? = loadData()
            ((d)!!.subscriptions)!!.clear()
            if ((subs != null)) {
                ((d)!!.subscriptions)!!.addAll((subs)!!)
            }
            return saveData(d)
        }
    }
    /** Upsert one subscription (by id) without touching profiles. */
    open fun upsertSubscription(sub: Subscription?): Boolean {
        if ((sub == null)) {
            return false
        }
        if (StoreData.subscriptionFieldOverCap(sub)) return false
        synchronized((CACHE_LOCK)!!) {
            var d: StoreData.Data? = loadData()
            var replaced: Boolean = false
            var i____loop8: Int = 0
            __loop8@ while ((i____loop8 < ((d)!!.subscriptions)!!.size)) {
                if (((((d)!!.subscriptions)!!.`get`(i____loop8))!!.id)!!.equals((sub)!!.id)) {
                    ((d)!!.subscriptions)!!.`set`(i____loop8, sub)
                    replaced = true
                }
                i____loop8++
            }
            if (!(replaced)) {
                if ((((d)!!.subscriptions)!!.size >= StoreData.MAX_SUBSCRIPTIONS)) {
                    return false
                }
                ((d)!!.subscriptions)!!.add(sub)
            }
            return saveData(d)
        }
    }
    /** Subscription edit + ping clear in ONE save (F9/#102,
     *  vc31300): the old two-save path could persist the
     *  edit while the ping-clear save failed unchecked,
     *  leaving stale ping for a changed subscription. Epoch
     *  bump inside the same lock so a ping run started
     *  before the edit cannot resurrect late results. */
    open fun upsertSubscriptionClearingPing313(sub: Subscription?): Boolean {
        // vc31300 QA: a blank id would match every manual
        // profile (subscriptionId "") in the ping clear and
        // any blank-id subscription in the replace loop.
        if (sub == null || (sub.id ?: "").isBlank()) return false
        if (StoreData.subscriptionFieldOverCap(sub)) return false
        synchronized((CACHE_LOCK)!!) {
            var d: StoreData.Data? = loadData()
            var replaced: Boolean = false
            for (i in ((d)!!.subscriptions)!!.indices) {
                if (((((d)!!.subscriptions)!![i])!!.id)!!.equals((sub)!!.id)) {
                    ((d)!!.subscriptions)!![i] = sub; replaced = true
                }
            }
            if (!replaced) {
                if (((d)!!.subscriptions)!!.size >= StoreData.MAX_SUBSCRIPTIONS) return false
                ((d)!!.subscriptions)!!.add(sub)
            }
            (Health.PING_EPOCH)!!.incrementAndGet()
            for (pr in ((d)!!.profiles)!!) {
                if (((sub)!!.id)!!.equals((pr)!!.subscriptionId)) {
                    (pr)!!.pingMs = (-(2)).toLong()
                    (pr)!!.tcpPingMs = (-(2)).toLong()
                    (pr)!!.lastPingKind = ""
                }
            }
            return saveData(d)
        }
    }
    open fun loadRules(): MutableList<Routing.Rule?>? {
        return (loadData())!!.rules
    }
    open fun saveRules(rules: MutableList<Routing.Rule?>?): Boolean {
        // Encode keeps MAX_RULES; refuse more instead of
        // silently losing rule 501 on restart (audit v2.75).
        if (((rules != null) && ((rules)!!.size > StoreData.MAX_RULES))) {
            return false
        }
        synchronized((CACHE_LOCK)!!) {
            var d: StoreData.Data? = loadData()
            ((d)!!.rules)!!.clear()
            if ((rules != null)) {
                ((d)!!.rules)!!.addAll((rules)!!)
            }
            return saveData(d)
        }
    }
    open fun loadPerApp(): Routing.PerApp? {
        return (loadData())!!.perApp
    }
    open fun savePerApp(perApp: Routing.PerApp?): Boolean {
        synchronized((CACHE_LOCK)!!) {
            var d: StoreData.Data? = loadData()
            (d)!!.perApp = (if ((perApp == null)) Routing.PerApp() else (perApp)!!.copy())
            // Decode keeps only 500 packages; cap at save so the
            // rest do not silently flip routing after restart.
            // Explicit reject, never silent truncation (v2.77).
            if (((((d)!!.perApp)!!.packages)!!.size > 500)) {
                return false
            }
            return saveData(d)
        }
    }
    // ------------------------------------------------------------ legacy API
    open fun getSubUrl(): String? {
        var subs: MutableList<Subscription?>? = loadSubscriptions()
        return (if ((subs)!!.isEmpty()) "" else ((subs)!!.`get`(0))!!.url)
    }
    open fun setSubUrl(u: String?) {
        if (((u == null) || ((u)!!.trim { it <= ' ' })!!.isEmpty())) {
            return
        }
        upsertSubscription(Subscription((u)!!.trim { it <= ' ' }))
    }
    open fun getSelectedId(): String? {
        return getStr("selected", "")
    }
    /** Backup settings are allowlisted (StoreData): a supplied
         *  backup can never enable allowInsecure/LAN/proxy-only or
         *  carry credentials (proxyPass) out in an export. */
    /** Typed settings snapshot for encrypted backup. */
    open fun settingsSnapshot(): MutableMap<String?, String?>? {
        var `out`: MutableMap<String?, String?>? = java.util.LinkedHashMap<String?, String?>()
        __loop9@ for (e in (((sp)!!.getAll())!!.entries)!!) {
            if (backupExcludedKey((e)!!.key)) {
                continue@__loop9
            }
            var v: Any? = (e)!!.value
            if ((v is Boolean)) {
                (`out`)!!.put((e)!!.key, ("b:" + v))
            } else if ((v is Long)) {
                (`out`)!!.put((e)!!.key, ("l:" + v))
            } else if ((v is Int)) {
                (`out`)!!.put((e)!!.key, ("i:" + v))
            } else if ((v is Float)) {
                (`out`)!!.put((e)!!.key, ("f:" + v))
            } else if ((v is String)) {
                (`out`)!!.put((e)!!.key, ("s:" + v))
            }
        }
        return `out`
    }
    /** Atomic backup-export snapshot (audit v3.02): data +
     *  settings + selected id are read in ONE lock hold, so a
     *  concurrent save cannot tear the export; over-cap /
     *  dropped / degraded views return null instead of a
     *  silently truncated "successful" backup. */
    open fun backupExportSnapshot(): StoreData.Data? {
        synchronized((CACHE_LOCK)!!) {
            var d: StoreData.Data? = loadData()
            if (!StoreData.isExportableStatus(encryptionStatus)
                || (d)!!.droppedRecords > 0
                || StoreData.overCapCount(d) > 0) return null
            (d)!!.settings = settingsSnapshot()
            (d)!!.selectedId = getSelectedId()
            return d
        }
    }
    /** Rescue export (audit v3.02): degraded recovery view
     *  with real content, same atomic read; null when there
     *  is nothing readable to rescue. */
    /** Export snapshot (qa v3.02): clean view or degraded
     *  rescue view (caller confirms rescue explicitly);
     *  null when export must refuse. */
    open fun exportSnapshot(): StoreData.Data? {
        synchronized((CACHE_LOCK)!!) {
            var d: StoreData.Data? = loadData()
            if (!(StoreData.exportAllowed(encryptionStatus,
                    (d)!!.droppedRecords))) {
                return null
            }
            if ((StoreData.overCapSection(d) != null)) {
                return null
            }
            (d)!!.settings = settingsSnapshot()
            (d)!!.selectedId = getSelectedId()
            return d
        }
    }
    open fun rescueExportSnapshot(): StoreData.Data? {
        synchronized((CACHE_LOCK)!!) {
            var d: StoreData.Data? = loadData()
            if (!StoreData.isRescueExportableStatus(encryptionStatus, d)
                || StoreData.overCapCount(d) > 0) return null
            (d)!!.settings = settingsSnapshot()
            (d)!!.selectedId = getSelectedId()
            return d
        }
    }
    /** Strict pre-validation: any malformed typed entry rejects
         *  the whole settings import instead of silently restoring a
         *  partial set and reporting success (audit v2.36). */
    open fun settingsValid(settings: MutableMap<String?, String?>?): Boolean {
        if ((settings == null)) {
            return true
        }
        __loop10@ for (e in ((settings)!!.entries)!!) {
            var k: String? = (e)!!.key
            var v: String? = (e)!!.value
            if (backupExcludedKey(k)) {
                continue@__loop10
            }
            if ((((v == null) || ((v)!!.length < 2)) || ((v)!![1] != ':'))) {
                return false
            }
            var body: String? = (v)!!.substring(2)
            // Type must match the key (audit v2.75): "s:false"
            // for a boolean key imported "successfully" but
            // the typed getter kept returning the default.
            if (!(StoreData.backupSettingTypeMatches(k, (v)!![0]))) {
                return false
            }
            try {
                when ((v)!![0]) {
                    'b' -> {
                        if ((!("true".equals(body)) && !("false".equals(body)))) {
                            return false
                        }
                    }
                    'l' -> {
                        java.lang.Long.parseLong(body)
                    }
                    'i' -> {
                        java.lang.Integer.parseInt(body)
                    }
                    'f' -> {
                        java.lang.Float.parseFloat(body)
                    }
                    's' -> {
                        // userAssets in a backup (table 37)
                        // must parse losslessly, pins included;
                        // a line that would be silently dropped
                        // rejects the settings import instead.
                        if ("userAssets".equals(k)
                                && (body ?: "").trim { it <= ' ' }
                                    .isNotEmpty()) {
                            var parsedAssets =
                                StoreData.parseUserAssets(body ?: "")
                            var lines = (body ?: "").split("\n")
                                .count { it.trim { c -> c <= ' ' }
                                    .isNotEmpty() }
                            if (parsedAssets.size != lines) {
                                return false
                            }
                        }
                    }
                    else -> {
                        return false
                    }
                }
            } catch (ex: Exception) {
                return false
            }
        }
        return true
    }
    private fun putSettings(ed: SharedPreferences.Editor?, settings: MutableMap<String?, String?>?) {
        if ((settings == null)) {
            return
        }
        __loop11@ for (e in ((settings)!!.entries)!!) {
            var k: String? = (e)!!.key
            var v: String? = (e)!!.value
            if (((backupExcludedKey(k) || (v == null)) || ((v)!!.length < 2))) {
                continue@__loop11
            }
            when ((v)!![0]) {
                'b' -> {
                    (ed)!!.putBoolean(k, java.lang.Boolean.parseBoolean((v)!!.substring(2)))
                }
                'l' -> {
                    (ed)!!.putLong(k, java.lang.Long.parseLong((v)!!.substring(2)))
                }
                'i' -> {
                    (ed)!!.putInt(k, java.lang.Integer.parseInt((v)!!.substring(2)))
                }
                'f' -> {
                    (ed)!!.putFloat(k, java.lang.Float.parseFloat((v)!!.substring(2)))
                }
                's' -> {
                    // A restored manual language choice is never
                    // rejected for being non-fa/en: any shipped
                    // code (de, zh-TW, zh_TW, pt-BR, ...) lands in
                    // canonical form; only an unrecognized value
                    // falls back to following the phone ("system").
                    if ("language".equals(k)) {
                        (ed)!!.putString(k,
                            L10n.canonical((v)!!.substring(2)) ?: L10n.SYSTEM)
                    } else if ("userAssets".equals(k)) {
                        // Canonical form with pins (table 37).
                        (ed)!!.putString(k,
                            StoreData.serializeUserAssets(
                                StoreData.parseUserAssets(
                                    (v)!!.substring(2))))
                    } else {
                        (ed)!!.putString(k, (v)!!.substring(2))
                    }
                }
                else -> {
                }
            }
        }
    }
    open fun applySettings(settings: MutableMap<String?, String?>?): Boolean {
        if (!(settingsValid(settings))) {
            return false
        }
        if (((settings == null) || (settings)!!.isEmpty())) {
            return true
        }
        var ed: SharedPreferences.Editor? = (sp)!!.edit()
        putSettings(ed, settings)
        var ok: Boolean = (ed)!!.commit()
        // Snapshot refresh after import (audit v3.02): the
        // settings snapshot must not stay stale and resurrect
        // pre-import values after a later wipe.
        if (ok) try { snapshotSettings(true) } catch (ignored: Throwable) { }
        return ok
    }
    /** Atomic backup import: merged data blob + settings +
         *  selected id land in ONE commit under the process lock, so
         *  a crash/failure cannot leave a half-restored state and a
         *  concurrent fetcher merge is not overwritten (audit v2.36).
         *  The merge function runs on the fresh data inside the lock
         *  and returns the selected id to store ("" = keep current). */
    open fun importBackupAtomic(merge: java.util.function.Function<StoreData.Data?, String?>?, settings: MutableMap<String?, String?>?): Boolean {
        return importBackupAtomic(merge, settings, null)
    }
    /** incoming (audit v3.02): sections the backup carries
     *  replace current ones even when empty (import can clear
     *  rules/per-app/free); absent sections never wipe. */
    open fun importBackupAtomic(merge: java.util.function.Function<StoreData.Data?, String?>?, settings: MutableMap<String?, String?>?, incoming: StoreData.Data?): Boolean {
        if (!(settingsValid(settings))) {
            return false
        }
        var selectedBeforeImport: String? = getSelectedId()
        var importOk: Boolean = false
        try {
        synchronized((CACHE_LOCK)!!) {
            var outermost304: Boolean = (dataTxnDepth == 0)
            dataTxnDepth++
            try {
            var d: StoreData.Data? = loadData()
            // Pre-import copy for the before-commit snapshot
            // (audit v3.04): a crash mid-import rolls back to
            // this, never to a half-merged state.
            var preImport304: StoreData.Data? = (d)!!.copy()
            var preImportDegraded304: Boolean =
                StoreData.isDegradedStatus(encryptionStatus)
            var selected: String? = (merge)!!.apply(d)
            if (incoming != null) {
                StoreData.applyBackupSections(d, incoming)
            }
            if (StoreData.overCapCount(d) > 0
                || StoreData.overCapSection(d) != null) {
                encryptionStatus = "too-large"
                return false
            }
            // Import checks subscription field caps exactly like
            // a normal save (audit v3.04): an over-cap field
            // would silently truncate on the next decode.
            for (s in ((d)!!.subscriptions)!!) {
                if (StoreData.subscriptionFieldOverCap(s)) {
                    encryptionStatus = "too-large"
                    return false
                }
            }
            if ((d)!!.futureVersion) {
                return false
            }
            // Preserve a corrupt/dropped blob before import
            // overwrites it, same as saveDataLocked (audit v2.38).
            run {
                var corrupt: Boolean = ((((d)!!.droppedRecords > 0) || "corrupt".equals(encryptionStatus)) || "decrypt-failed".equals(encryptionStatus))
                var plain0: String? = getStr("dataPlain", null)
                if (((plain0 != null) && StoreData.isFutureVersion(plain0))) {
                    return false
                }
                if (((plain0 != null) && StoreData.isCorrupt(plain0))) {
                    corrupt = true
                }
                var enc0: String? = getStr("dataEnc", null)
                if ((enc0 != null)) {
                    try {
                        var json0: String? = decrypt(enc0)
                        if (StoreData.isFutureVersion(json0)) {
                            return false
                        }
                        if (StoreData.isCorrupt(json0)) {
                            corrupt = true
                        }
                    } catch (e: Exception) {
                        corrupt = true
                    }
                }
                if (corrupt) {
                    // explicit user-confirmed restore is the one path
                    // that may replace a degraded primary, after
                    // preserving it in corrupt generations (qa).
                    if ((enc0 != null) && !preserveCorruptGenerations(
                            StoreData.CORRUPT_KEYS, enc0)) {
                        return false
                    }
                }
                if ((plain0 != null) && (StoreData.isCorrupt(plain0)
                        || ((enc0 == null)
                            && ((d)!!.droppedRecords > 0)))) {
                    if (!preservePlainCorruptEncrypted(plain0)) {
                        return false
                    }
                }
            }
            (d)!!.generation = nextGeneration(d)
            (d)!!.savedAtMs = System.currentTimeMillis()
            var json: String? = StoreData.encode(d)
            if (((json)!!.length > ((16 * 1024) * 1024))) {
                encryptionStatus = "too-large"
                return false
            }
            if (!StoreData.roundtripOk(d, json)) {
                encryptionStatus = "roundtrip-failed"
                return false
            }
            var ed: SharedPreferences.Editor? = (sp)!!.edit()
            (ed)!!.remove("degradedStatus")
            var importEnc: String? = null
            try {
                importEnc = encrypt(json)
                ((((ed)!!.putString("dataEnc", importEnc))!!.remove("dataPlain"))!!.putInt("schemaVersion", 2))
                (ed)!!.putLong("dataGenEnc", (d)!!.generation)
                if (!preserveLegacyInto(ed)) {
                    // Dropped legacy records could not be
                    // preserved encrypted: abort the import
                    // with the stored primary and legacy
                    // copies untouched (editor discarded).
                    encryptionStatus = "keystore-error"
                    return false
                }
                if (!preservePlainInto(ed, d)) {
                    // Richer legacy plain could not be preserved
                    // encrypted: abort, dataPlain untouched.
                    encryptionStatus = "keystore-error"
                    return false
                }
                if (!preserveLegacyOriginalsInto(ed, d)) {
                    encryptionStatus = "keystore-error"
                    return false
                }
                (ed)!!.remove("degradedStatus")
            } catch (e: Exception) {
                // No plaintext primary: an import that cannot
                // encrypt writes nothing readable and leaves
                // the stored primary untouched (editor
                // discarded, no partial restore).
                encryptionStatus = "keystore-error"
                return false
            }
            encryptionStatus = "keystore"
            // F12: rotate the previous healthy blob (outgoing)
            // into both previous-healthy slots in the same
            // commit, so a wrong restore still has an internal
            // rollback copy.
            var outgoingEnc: String? = getStr("dataEnc", null)
            var prevEnc295: String? = outgoingEnc
            if ((prevEnc295 != null)) {
                try {
                    var outJson: String? = decrypt(prevEnc295)
                    if (!(StoreData.isCorrupt(outJson)) && !(StoreData.isFutureVersion(outJson))) {
                        var outData304 = StoreData.decode(outJson)
                        // Table 30: rotation alone places the
                        // outgoing blob at generation 1 and
                        // shifts older generations down. The
                        // extra explicit puts overwrote the
                        // shifted distinct generation with a
                        // copy of the outgoing blob.
                        rotateBackupGenerations(ed, prevEnc295,
                            outJson,
                            maxOf(outData304!!.generation,
                                slotGen("dataGenEnc")))
                    }
                } catch (ignored: Throwable) {
                }
            }
            putSettings(ed, settings)
            // Deferred setSelectedId from merge wins (qa v3.04).
            var selectedToStore304: String? = null
            if (hasPendingSelected) {
                selectedToStore304 = pendingSelectedId
            } else if (((selected != null) && !((selected)!!.isEmpty()))) {
                selectedToStore304 = selected
            }
            if ((selectedToStore304 != null)) {
                (ed)!!.putString("selected", selectedToStore304)
            }
            if (StoreData.rotatedSlotsNeedScrub(preImport304, d,
                    preImportDegraded304)) {
                // Import emptied a section: scrub EVERY
                // rotated/corrupt generation (reaudit 8) or
                // the emptied section resurrects on recovery.
                for (key in StoreData.BACKUP_KEYS) {
                    if (StoreData.hasUserContent(d)
                            && importEnc != null) {
                        (ed)!!.putString(key, importEnc)
                    } else {
                        (ed)!!.remove(key)
                    }
                }
                for (k in arrayOf("dataGenPrev", "dataGenBackup",
                        "dataGenBackup2", "dataGenBackup3")) {
                    if (StoreData.hasUserContent(d)) {
                        (ed)!!.putLong(k, (d)!!.generation)
                    } else {
                        (ed)!!.remove(k)
                    }
                }
                for (key in StoreData.CORRUPT_KEYS) {
                    (ed)!!.remove(key)
                }
                for (key in StoreData.PLAIN_CORRUPT_KEYS) {
                    (ed)!!.remove(key)
                }
            }
            // Snapshot BEFORE import commit = pre-import data
            // (rollback copy), AFTER = imported data (audit
            // v3.04). A degraded pre-import view never overwrites
            // a richer existing snapshot.
            if (StoreData.hasUserContent(preImport304)
                && (!preImportDegraded304
                    || preImport304!!.generation
                        >= (loadSnapshotData()?.generation ?: 0L))) {
                writeSnapshot(StoreData.encode(preImport304), preImport304)
            }
            var ok: Boolean = (ed)!!.commit()
            if (ok) {
                importOk = true
                if (hasPendingSelected) pendingSelectedCommitted = true
                // Mirror imported appearance/language (qa v3.05).
                if (settings != null) {
                    for ((k, v) in settings) {
                        if (v != null && v.length >= 2) {
                            when (v[0]) {
                                's' -> mirrorSetting304(k,
                                    if ("language" == k)
                                        L10n.canonical(v.substring(2)) ?: L10n.SYSTEM
                                    else v.substring(2))
                                'b' -> mirrorSetting304(k,
                                    java.lang.Boolean.parseBoolean(v.substring(2)))
                            }
                        }
                    }
                }
                writeSnapshot(json, d, true)
                // Settings snapshot refresh after import
                // (audit v3.02), synchronous commit inside.
                try { snapshotSettings(true) } catch (ignored: Throwable) { }
                (d)!!.droppedRecords = 0
                cachedData = (d)!!.copy()
                cachedStatus = encryptionStatus
                var enc: String? = getStr("dataEnc", null)
                cachedRaw = (if ((enc != null)) enc else getStr("dataPlain", null))
            } else {
                cachedData = null
                cachedRaw = null
                cachedStatus = null
            }
            return ok
            } finally {
                dataTxnDepth--
                if (outermost304) {
                    hasPendingSelected = false
                    pendingSelectedId = null
                    pendingSelectedCommitted = false
                }
            }
        }
        } finally {
            // Selected-id side effect inside merge rolls back
            // on any import failure (audit v3.02).
            if (!importOk) restoreSelected(selectedBeforeImport)
        }
    }
    /** Selection moves only with a successful commit
     *  (qa v3.04); inside a transaction it is deferred to
     *  the data commit. Degraded read-only refuses it. */
    open fun setSelectedId(id: String?): Boolean {
        synchronized((CACHE_LOCK)!!) {
            if ((dataTxnDepth == 0) && isDegradedReadOnly()) {
                return false
            }
            if ((dataTxnDepth > 0)) {
                pendingSelectedId = id
                hasPendingSelected = true
                pendingSelectedCommitted = false
                return true
            }
            if ((sp)!!.contains("selected")
                && (getSelectedId() ?: "").equals(id ?: "")) {
                if ((cachedData != null)) {
                    (cachedData)!!.selectedId = id
                }
                return true
            }
            return commitSelectedId(id)
        }
    }
    /** Settings setters refresh the snapshot synchronously
     *  (audit v3.02) so it never goes stale between saves. */
    private fun isMirroredKey305(k: String?): Boolean =
        k == "theme" || k == "themeId" || k == "appearance"
            || k == "dynamicColor" || k == "language"
    /** Theme/appearance/language mirror into the settings
     *  snapshot immediately (qa v3.04/v3.05), main prefs
     *  commit first in the setters below. */
    private fun mirrorSetting304(k: String?, v: Any?) {
        try {
            if (isMirroredKey305(k)) {
                var e: SharedPreferences.Editor? = (backupSp)!!.edit()
                when (v) {
                    is String -> (e)!!.putString(k, v)
                    is Boolean -> (e)!!.putBoolean(k, v)
                    else -> return
                }
                (e)!!.commit()
            }
        } catch (ignored: Throwable) { }
    }
    open fun refreshSettingsSnapshot() {
        try { snapshotSettings() } catch (ignored: Throwable) { }
    }
    // Type-safe getters: a pref whose stored type changed across an
    // app update must return the default, never crash on open
    // (ClassCastException from SharedPreferences typed getters).
    open fun getBool(k: String?, def: Boolean): Boolean {
        try {
            return (sp)!!.getBoolean(k, def)
        } catch (e: ClassCastException) {
            return def
        }
    }
    open fun setBool(k: String?, v: Boolean) {
        synchronized((CACHE_LOCK)!!) {
            // Equal value = no commit (audit v3.04 third pass).
            if ((sp)!!.contains(k!!) && getBool(k, !v) == v) return
            (((sp)!!.edit())!!.putBoolean(k, v))!!.commit()
            if (isMirroredKey305(k)) mirrorSetting304(k, v)
            refreshSettingsSnapshot()
        }
    }
    /** Synchronous save for safety toggles; false = not persisted. */
    /** One editor, one commit (v2.91 connect path): three
         *  separate commits meant three fsyncs before Connected. */
    open fun setWasConnectedCommit(connected: Boolean, atMs: Long, profileId: String?): Boolean {
        if (getBool("wasConnected", !connected) == connected
            && (sp)!!.contains("wasConnected")
            && getLong("wasConnectedAtMs", -1L) == atMs
            && (getStr("wasConnectedProfileId", "") ?: "")
                .equals(profileId ?: "")) return true
        try {
            return (((((sp)!!.edit())!!.putBoolean("wasConnected", connected))!!.putLong("wasConnectedAtMs", atMs))!!.putString("wasConnectedProfileId", (if ((profileId == null)) "" else profileId)))!!.commit()
        } catch (t: Throwable) {
            return false
        }
    }
    /** Remove a pref key synchronously (table 31):
     *  clearing consent deletes the key instead of leaving
     *  a dead false marker behind. */
    open fun removeKeyCommit(k: String?): Boolean {
        if (k == null) return false
        if (!((sp)!!.contains(k))) return true
        return try {
            var ok: Boolean = (((sp)!!.edit())!!.remove(k))!!
                .commit()
            if (ok) refreshSettingsSnapshot()
            ok
        } catch (e: Throwable) { false }
    }
    open fun setBoolCommit(k: String?, v: Boolean): Boolean {
        if ((sp)!!.contains(k!!) && getBool(k, !v) == v) return true
        try {
            var ok: Boolean = (((sp)!!.edit())!!.putBoolean(k, v))!!.commit()
            if (ok && isMirroredKey305(k)) mirrorSetting304(k, v)
            if (ok) refreshSettingsSnapshot()
            return ok
        } catch (e: Throwable) {
            return false
        }
    }
    /** LAN proxy credentials encrypted with the Keystore key,
         *  never plaintext prefs (audit v2.36). Legacy plaintext is
         *  migrated and removed on first read; if encryption is
         *  unavailable the value is not stored at all (fail closed). */
    open fun getSecretStr(k: String?): String? {
        var enc: String? = getStr((k + "Enc"), null)
        if ((enc != null)) {
            try {
                return decrypt(enc)
            } catch (e: Exception) {
                // Encrypted copy unreadable: a surviving legacy
                // plaintext copy is still the user's secret,
                // never report empty while it exists.
                var plain0: String? = getStr(k, null)
                if (plain0 != null) return plain0
                return ""
            }
        }
        var plain: String? = getStr(k, null)
        if ((plain != null)) {
            // Migration failure must not destroy the only
            // copy (audit v3.02 DATA): if encrypt/commit
            // fails, the legacy plaintext stays exactly where
            // it is (read-only) for a later retry instead of
            // being removed — and it is never rewritten
            // readable anywhere. On success the encrypted
            // copy and plaintext removal land in one commit
            // (setSecretStr).
            setSecretStr(k, plain)
            return plain
        }
        return ""
    }
    open fun setSecretStr(k: String?, v: String?): Boolean {
        // Equal secret = no re-encrypt/commit.
        if (getStr(k, null) == null
            && getStr((k + "Enc"), null) != null
            && getSecretStr(k).equals(v ?: "")) return true
        try {
            var enc: String? = encrypt((if ((v == null)) "" else v))
            return ((((sp)!!.edit())!!.putString((k + "Enc"), enc))!!.remove(k))!!.commit()
        } catch (e: Exception) {
            // Keep the legacy plaintext secret.
            // Migration failure must not destroy the legacy
            // plaintext secret (qa v3.02 DATA); it
            // stays for a later retry, nothing new is stored.
            // Clearing (empty value) is still fail-closed.
            return false
        }
    }
    /** One-time v2.37 remap of pref-held profile ids (selected,
         *  chain, favorites) from the legacy identity formula. */
    open fun remapLegacyProfileIds() {
        // Once per process (audit v3.04 third pass): every
        // Store construction re-ran the heavy legacy-id
        // remap over all profiles. Only a healthy load
        // marks it done; a degraded view retries later.
        synchronized((CACHE_LOCK)!!) {
        if (remapDone304) return
        try {
            var d: StoreData.Data? = loadData()
            // Never remap selection/favorites from a degraded
            // view (qa v3.04): ids there may be a recovery
            // copy's, not the primary's.
            if (StoreData.isDegradedStatus(encryptionStatus)
                || "future-version".equals(encryptionStatus)
                || "decrypt-failed".equals(encryptionStatus)) {
                return
            }
            // Unambiguous only (audit v2.53): last-wins map could
            // remap selection/chain/favorites to a wrong server,
            // and a current canonical id must never be remapped.
            var map: MutableMap<String?, String?>? = StoreData.unambiguousLegacyMap((d)!!.profiles, (d)!!.freeProfiles)
            var ambiguous: MutableSet<String?>? = StoreData.legacyAmbiguousIds((d)!!.profiles, (d)!!.freeProfiles)
            var canonical: MutableSet<String?>? = java.util.HashSet<String?>()
            __loop12@ for (pr in ((d)!!.profiles)!!) {
                (canonical)!!.add((pr)!!.id)
            }
            __loop13@ for (pr in ((d)!!.freeProfiles)!!) {
                (canonical)!!.add((pr)!!.id)
            }
            if (((map)!!.isEmpty() && (ambiguous)!!.isEmpty())) {
                remapDone304 = true
                return
            }
            var e: SharedPreferences.Editor? = (sp)!!.edit()
            var dirty: Boolean = false
            __loop14@ for (key in arrayOf("selected", "chainProfileId")) {
                var cur: String? = getStr(key, "")
                if ((canonical)!!.contains((cur)!!)) {
                    continue@__loop14
                }
                if ((ambiguous)!!.contains((cur)!!)) {
                    (e)!!.putString(key, "")
                    dirty = true
                } else if (((map)!!.containsKey(cur) && !(((map)!!.`get`(cur))!!.equals(cur)))) {
                    (e)!!.putString(key, (map)!!.`get`(cur))
                    dirty = true
                }
            }
            var fav: String? = getStr("favoriteIds", "")
            if (!((fav)!!.isEmpty())) {
                var `out`: java.util.LinkedHashSet<String?>? = java.util.LinkedHashSet<String?>()
                __loop15@ for (id in (java.util.regex.Pattern.compile(",").split((fav)!!))!!) {
                    if ((id)!!.isEmpty()) {
                        continue@__loop15
                    }
                    if ((canonical)!!.contains((id)!!)) {
                        (`out`)!!.add(id)
                    } else if (!((ambiguous)!!.contains((id)!!))) {
                        (`out`)!!.add((map)!!.getOrDefault(id, id))
                    }
                }
                var joined: String? = `out`!!.joinToString(",")
                if (!((joined)!!.equals(fav))) {
                    (e)!!.putString("favoriteIds", joined)
                    dirty = true
                }
            }
            if (dirty) {
                (e)!!.commit()
            }
            remapDone304 = true
        } catch (ignored: Throwable) {
        }
        }
    }
    open fun getStr(k: String?, def: String?): String? {
        try {
            var v: String? = (sp)!!.getString(k, def)
            return (if ((v == null)) def else v)
        } catch (e: ClassCastException) {
            return def
        }
    }
    open fun setStr(k: String?, v: String?) {
        synchronized((CACHE_LOCK)!!) {
            if ((sp)!!.contains(k!!)
                && (getStr(k, null) ?: "").equals(v ?: "")
                && (getStr(k, null) != null) == (v != null)) return
            (((sp)!!.edit())!!.putString(k, v))!!.commit()
            if (isMirroredKey305(k)) mirrorSetting304(k, v)
            refreshSettingsSnapshot()
        }
    }
    /** Synchronous save (was-connected must survive an app
         *  update killing the process, v2.56). */
    open fun setStrCommit(k: String?, v: String?): Boolean {
        if ((sp)!!.contains(k!!)
            && (getStr(k, null) ?: "").equals(v ?: "")
            && (getStr(k, null) != null) == (v != null)) return true
        try {
            var ok: Boolean = (((sp)!!.edit())!!.putString(k, v))!!.commit()
            if (ok && isMirroredKey305(k)) mirrorSetting304(k, v)
            if (ok) refreshSettingsSnapshot()
            return ok
        } catch (e: Throwable) {
            return false
        }
    }
    open fun getInt(k: String?, def: Int): Int {
        try {
            return (sp)!!.getInt(k, def)
        } catch (e: ClassCastException) {
            try {
                return ((sp)!!.getLong(k, (def).toLong())).toInt()
            } catch (e2: ClassCastException) {
                return def
            }
        }
    }
    open fun setInt(k: String?, v: Int) {
        synchronized((CACHE_LOCK)!!) {
            if ((sp)!!.contains(k!!)
                && getInt(k, v + 1) == v) return
            (((sp)!!.edit())!!.putInt(k, v))!!.commit()
            refreshSettingsSnapshot()
        }
    }
    open fun getLong(k: String?, def: Long): Long {
        try {
            return (sp)!!.getLong(k, def)
        } catch (e: ClassCastException) {
            try {
                return ((sp)!!.getInt(k, (def).toInt())).toLong()
            } catch (e2: ClassCastException) {
                return def
            }
        }
    }
    open fun setLong(k: String?, v: Long) {
        synchronized((CACHE_LOCK)!!) {
            if ((sp)!!.contains(k!!)
                && getLong(k, v + 1L) == v) return
            (((sp)!!.edit())!!.putLong(k, v))!!.commit()
            refreshSettingsSnapshot()
        }
    }
    open fun setLongCommit(k: String?, v: Long): Boolean {
        if ((sp)!!.contains(k!!) && getLong(k, v + 1L) == v)
            return true
        try {
            var ok: Boolean = (((sp)!!.edit())!!.putLong(k, v))!!.commit()
            if (ok) refreshSettingsSnapshot()
            return ok
        } catch (e: Throwable) {
            return false
        }
    }
    /** R3-02: choose+save the runtime SOCKS port once per
     *  connect start (dynamicPort on): random 10000..65534,
     *  avoiding reserved ports, both socks+http verified
     *  free. Dynamic off returns the stored socksPort.
     *  Throws explicitly when no candidate is free. */
    @Synchronized open fun refreshRuntimeSocksPort(): Int {
        if (!getBool("dynamicPort", false)) return getInt("socksPort", 10808)
        val avoid = setOf(1819, 1820, 1821, 10808, 10809, 10810, 10811)
        repeat(64) {
            val cand = 10000 + java.security.SecureRandom().nextInt(55535)
            if (cand !in avoid && cand + 1 !in avoid &&
                AetherEngine.portFree(cand) && AetherEngine.portFree(cand + 1)) {
                setInt("runtimeSocksPort", cand)
                return cand
            }
        }
        throw IllegalStateException("dynamic socks port unavailable")
    }
    /** Full engine options from settings + stored rules/pool/chain. */
    open fun options(): XrayConfig.Options? {
        var d: StoreData.Data? = loadData()
        var o: XrayConfig.Options? = XrayConfig.Options()
        (o)!!.iranBypass = getBool("iranBypass", true)
        // owner: Iranian sites/apps direct by default
        (o)!!.blockAds = getBool("blockAds", false)
        (o)!!.blockAdult = getBool("blockAdult", false)
        (o)!!.blockQuic = getBool("blockQuic", true) // R3-44 default on; stored choice preserved
        (o)!!.lanBypass = getBool("lanBypass", true)
        (o)!!.ipv6 = getBool("ipv6", true)
        (o)!!.dnsServer = getStr("dns", "https://8.8.8.8/dns-query") // R3-28
        (o)!!.vpnDns = getStr("vpnDns", "8.8.8.8") // R3-28
        (o)!!.dnsMode = getStr("dnsMode", "plain")
        (o)!!.mtu = getInt("mtu", 1500)
        (o)!!.tunAddrV4 = getStr("vpnIfaceAddr", "172.19.0.1")
        (o)!!.proxyOnly = getBool("proxyOnly", false)
        (o)!!.socksPort = getInt("socksPort", 10808)
        (o)!!.httpPort = getInt("httpPort", 10809)
        (o)!!.lanShare = getBool("lanShare", false)
        (o)!!.customRules = (d)!!.rules
        (o)!!.balancerStrategy = getStr("balancerStrategy", "")
        // Pool/chain copies never carry transient user consent; only
        // the main profile copy in the service may, per connect.
        __loop16@ for (p in ((d)!!.profiles)!!) {
            (p)!!.stripUserAllowInsecure()
        }
        // Pool is filled whenever a balancer strategy is
        // set OR any stored profile is a policy group (not
        // only the selected one): probing/connecting an
        // unselected group still needs its member pool.
        var anyGroup304: Boolean = false
        __loopPool304@ for (p in ((d)!!.profiles)!!) {
            if (p != null
                    && "policygroup".equals((p)!!.protocol)) {
                anyGroup304 = true
                break@__loopPool304
            }
        }
        if (!(((o)!!.balancerStrategy)!!.isEmpty())
                || anyGroup304) {
            (o)!!.pool = (d)!!.profiles
        }
        // ProxyChain members: resolve the SELECTED chain's
        // chainMemberIds. A caller probing/connecting an
        // unselected chain must fill
        // Options.chainMembers/chainMembersMissing itself
        // (resolving every chain here would let a broken
        // unselected chain block unrelated connects).
        run {
            var selId304: String? = getSelectedId()
            var chainTarget: Profile? = null
            for (p in ((d)!!.profiles)!!) {
                if (p != null
                        && "proxychain".equals((p)!!.protocol)
                        && ((p)!!.id)!!.equals(selId304)) {
                    chainTarget = p
                }
            }
            if (chainTarget != null) {
                var byId304: MutableMap<String?, Profile?> =
                    java.util.LinkedHashMap()
                for (p in ((d)!!.profiles)!!) {
                    if (p != null
                            && !byId304.containsKey((p)!!.id)) {
                        byId304.put((p)!!.id, p)
                    }
                }
                var resolved: MutableList<Profile?> = ArrayList()
                var missing304: Boolean = false
                for (mid in (chainTarget)!!.chainMemberIds()) {
                    var mp: Profile? = byId304.get(mid)
                    if (mp == null) {
                        missing304 = true
                    } else {
                        resolved.add(mp)
                    }
                }
                var missParam304: String = ((chainTarget)!!
                    .param("chainMembersMissing") ?: "")
                    .trim { it <= ' ' }
                if (missParam304.isNotEmpty()
                        && !"0".equals(missParam304)
                        && !"false".equals(missParam304, true)) {
                    missing304 = true
                }
                (o)!!.chainMembers = resolved
                (o)!!.chainMembersMissing = missing304
            }
        }
        var chainId: String? = getStr("chainProfileId", "")
        // batch2-28: chain cannot be selected itself
        if ((chainId)!!.equals(getStr("selected", ""))) chainId = ""
        if (!((chainId)!!.isEmpty())) {
            __loop17@ for (p in ((d)!!.profiles)!!) {
                if (((p)!!.id)!!.equals(chainId)) {
                    (o)!!.chainProfile = p
                }
            }
            if (((o)!!.chainProfile == null)) {
                (o)!!.chainMissing = true
            }
        }
        var anti: AntiDpi? = AntiDpi()
        (anti)!!.fragmentEnabled = getBool("fragmentEnabled", false)
        (anti)!!.fragmentPackets = getStr("fragmentPackets", "tlshello")
        (anti)!!.fragmentLengths = getStr("fragmentLengths", "10-20")
        (anti)!!.fragmentDelays = getStr("fragmentDelays", "10-20")
        (anti)!!.dialMode = getStr("dialMode", "")
        (anti)!!.decoySni = getStr("decoySni", "")
        (anti)!!.decoyMethod = getStr("decoyMethod", "swap")
        // Only fragment is a global setting; cipherSuites/fp/dialMode/ECH
        // and decoy fields apply per profile from the link itself.
        (o)!!.antiDpi = anti
        (o)!!.logLevel = getStr("logLevel", "warning")
        if (!(getBool("speedFixV220", false))) {
            // One-time speed-fix (reaudit 51): options() is a
            // read path and must never overwrite a stored
            // user choice; only fill an absent value.
            var fill = StoreData.speedFixDomainStrategy(
                if ((sp)!!.contains("domainStrategy"))
                    getStr("domainStrategy", "") else null, false)
            if (fill != null) setStr("domainStrategy", fill)
            setBool("speedFixV220", true)
        }
        (o)!!.sniffingEnabled = getBool("sniffing", true)
        (o)!!.sniffingRouteOnly = getBool("sniffingRouteOnly", false)
        // route-only: dest override breaks CDN/video
        (o)!!.domainStrategy = getStr("domainStrategy", "AsIs")
        // IPIfNonMatch resolved every foreign domain before proxying: stalls
        (o)!!.fakeDns = getBool("fakeDns", true)
        (o)!!.preferIpv6 = getBool("preferIpv6", false)
        (o)!!.localDns = getBool("localDns", true)
        (o)!!.directDns = getStr("directDns", "localhost")
        (o)!!.dnsParallel = getBool("dnsParallel", false)
        (o)!!.dnsServeStale = getBool("dnsServeStale", false)
        (o)!!.dnsHosts = getStr("dnsHosts", "")
        // batch12-22: split DNS reachable from stored setting
        // (one "domains=server" entry per line).
        (o)!!.splitDns = (getStr("splitDns", "") ?: "").split("\n").map { it.trim() }.filter { it.contains("=") }.toMutableList()
        (o)!!.localProxy = getBool("localProxy", true)
        (o)!!.httpProxyVpn = getBool("httpProxyVpn", false)
        (o)!!.proxyUser = getSecretStr("proxyUser")
        (o)!!.proxyPass = getSecretStr("proxyPass")
        (o)!!.socksUdp = getBool("socksUdp", true)
        (o)!!.hevTun = getBool("hevTun", false)
        (o)!!.hevLogLevel = getStr("hevLogLevel", "warn")
        (o)!!.hevTcpTimeoutSec = getInt("hevTcpTimeoutSec", 300)
        (o)!!.hevUdpTimeoutSec = getInt("hevUdpTimeoutSec", 60)
        (o)!!.observatoryType = getStr("observatoryType", "leastPing")
        (o)!!.observatoryIntervalSec = getInt("observatoryInterval", 180)
        (o)!!.leastLoadIntervalSec = getInt("leastLoadInterval", 300)
        (o)!!.leastLoadMethod = getStr("leastLoadMethod", "HEAD")
        (o)!!.leastLoadSampling = getInt("leastLoadSampling", 2)
        (o)!!.leastLoadTimeoutSec = getInt("leastLoadTimeout", 30)
        (o)!!.dnsValidateRegion = getBool("dnsValidateRegion", false)
        (o)!!.hysteriaHopInterval = getInt("hysteriaHopInterval", 30)
        (o)!!.outboundResolveMethod = getStr("outboundResolveMethod", "0") // R3-36
        (o)!!.probeUrl = getStr("realDelayUrl", "https://www.gstatic.com/generate_204") // R3-13
        // batch5-33: observatory probe URL must be https.
        if (!((o)!!.probeUrl)!!.startsWith("https://")) {
            (o)!!.probeUrl = "https://www.gstatic.com/generate_204" // R3-13
        }
        if (getBool("dynamicPort", false)) {
            // R3-02: read the port chosen+saved at connect
            // start; never mint a fresh one per options().
            var savedDyn = getInt("runtimeSocksPort", 0)
            if (savedDyn !in 10000..65534) savedDyn = refreshRuntimeSocksPort()
            (o)!!.socksPort = savedDyn
            (o)!!.httpPort = savedDyn + 1
        }
        // Stored values from an older version are clamped, never a
        // connect-time failure loop.
        return XrayConfig.clampOptions(o)
    }
    companion object {
        private const val KEY_ALIAS: String = "icyng_store_v2"
        private val CACHE_LOCK: Any? = Any()
        private var cachedData: StoreData.Data? = null
        private var cachedRaw: String? = null
        // Load health travels with the process-wide cache (v3.02):
        // a fresh Store instance must not report "keystore" while
        // serving a restored-backup/corrupt recovery view, or the
        // anti-wipe guard is bypassed by instance churn.
        private var cachedStatus: String? = null
        @Volatile private var remapDone304: Boolean = false
        // Selected-id transaction (qa v3.04): setSelectedId
        // inside an updateData/import merge is deferred and
        // lands only with the data commit. CACHE_LOCK-guarded.
        private var dataTxnDepth: Int = 0
        private var pendingSelectedId: String? = null
        private var hasPendingSelected: Boolean = false
        private var pendingSelectedCommitted: Boolean = false
        private @JvmStatic fun backupExcludedKey(k: String?): Boolean {
            return !(StoreData.backupSettingAllowed(k))
        }
    }
}
