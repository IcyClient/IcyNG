package com.ali.icyng

import java.util.ArrayList
import java.util.LinkedHashMap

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
class StoreData {
    /** Per-profile allowInsecure consent key; never global, never backed up. */
    /** Single source of truth for decode caps. Import/merge paths
         *  enforce the same caps explicitly instead of silently
         *  dropping profiles on the next restart (audit v2.29). */
    /** Store blob / backup payload cap in chars: decode and
         *  isCorrupt refuse anything longer, so a backup payload
         *  over this could be written but never imported (v2.85).
         *  Backup.encrypt enforces the same bound up front. */
    private constructor() {
    }
    open class Data {
        @JvmField var profiles: MutableList<Profile?>? = ArrayList<Profile?>()
        @JvmField val subscriptions: MutableList<Subscription?>? = ArrayList<Subscription?>()
        @JvmField val rules: MutableList<Routing.Rule?>? = ArrayList<Routing.Rule?>()
        @JvmField var perApp: Routing.PerApp? = Routing.PerApp()
        @JvmField var selectedId: String? = ""
        /** Free-config discovery cache: SEPARATE from profiles; only
                 *  user-chosen entries ever move into profiles. */
        @JvmField var freeProfiles: MutableList<Profile?>? = ArrayList<Profile?>()
        @JvmField var freeUpdatedAt: Long = (0).toLong()
        /** Records dropped as invalid on decode (never silent). */
        @JvmField var droppedRecords: Int = 0
        /** Stored profiles retained on decode whose protocol
         *  was removed in vc32700. They stay visible and
         *  fail-closed unsupported; user data is never
         *  auto-deleted and saving is never blocked. */
        @JvmField var removedProfiles: Int = 0
        /** Backup preview disclosure (v2.84). */
        @JvmField var backupHeadersDropped: Int = 0
        @JvmField var backupInsecureReset: Int = 0
        /** Blob schema newer than this build: decode refuses to
                 *  downgrade it; caller must preserve the raw blob. */
        @JvmField var futureVersion: Boolean = false
        @JvmField var freeLastError: String? = ""
        /** Section presence on decode (backup import must not wipe
                 *  rules/per-app/free cache a backup never contained). */
        @JvmField var hasProfiles: Boolean = false
        @JvmField var hasSubscriptions: Boolean = false
        @JvmField var hasRules: Boolean = false
        @JvmField var hasPerApp: Boolean = false
        @JvmField var hasFree: Boolean = false
        /** App settings snapshot (backup only; typed "t:value"). */
        @JvmField var settings: MutableMap<String?, String?>? = java.util.LinkedHashMap<String?, String?>()
        /** Monotonic save generation + wall time (audit v3.04
         *  third pass): recovery picks the FRESHEST healthy
         *  slot, so an older prev/backup/snapshot can never
         *  resurrect records the user deleted in a newer save,
         *  and a newer intentionally-empty save wins over an
         *  older rich copy. 0 = legacy blob without stamps. */
        @JvmField var generation: Long = 0L
        @JvmField var savedAtMs: Long = 0L
        /** Deep copy: the store cache hands out copies only, so a
                 *  caller mutating its copy can never rewrite what another
                 *  screen/service sees or what a failed save left behind. */
        open fun copy(): StoreData.Data? {
            var c: StoreData.Data? = StoreData.Data()
            __loop1@ for (p in (profiles ?: ArrayList<Profile?>())) {
                if ((p != null)) {
                    ((c)!!.profiles)!!.add((p)!!.copy())
                }
            }
            __loop2@ for (s in (subscriptions
                    ?: ArrayList<Subscription?>())) {
                if ((s != null)) {
                    ((c)!!.subscriptions)!!.add(copySub(s))
                }
            }
            __loop3@ for (r in (rules
                    ?: ArrayList<Routing.Rule?>())) {
                if ((r != null)) {
                    ((c)!!.rules)!!.add(Routing.Rule.fromMap((r)!!.toMap()))
                }
            }
            (c)!!.perApp = (if ((perApp == null)) Routing.PerApp() else (perApp)!!.copy())
            (c)!!.selectedId = (if ((selectedId == null)) "" else selectedId)
            __loop4@ for (p in (freeProfiles
                    ?: ArrayList<Profile?>())) {
                if ((p != null)) {
                    ((c)!!.freeProfiles)!!.add((p)!!.copy())
                }
            }
            (c)!!.freeUpdatedAt = freeUpdatedAt
            (c)!!.droppedRecords = droppedRecords
            (c)!!.removedProfiles = removedProfiles
            (c)!!.backupHeadersDropped = backupHeadersDropped
            (c)!!.backupInsecureReset = backupInsecureReset
            (c)!!.futureVersion = futureVersion
            (c)!!.freeLastError = (if ((freeLastError == null)) "" else freeLastError)
            (c)!!.hasProfiles = hasProfiles
            (c)!!.hasSubscriptions = hasSubscriptions
            (c)!!.hasRules = hasRules
            (c)!!.hasPerApp = hasPerApp
            (c)!!.hasFree = hasFree
            if ((settings != null)) {
                ((c)!!.settings)!!.putAll((settings)!!)
            }
            (c)!!.generation = generation
            (c)!!.savedAtMs = savedAtMs
            return c
        }
    }
    /** User asset (PattNG user-assets shape): a named
     *  .dat file fetched from an https URL into the geo
     *  asset dir. Pure model/validation here; download,
     *  install and UI live in GeoUpdate/MainActivity. */
    open class UserAsset {
        @JvmField var name: String? = ""
        @JvmField var url: String? = ""
        /** Publisher SHA-256 (64 hex, lowercase) verified
         *  before install; "" = no publisher checksum. */
        @JvmField var sha256: String? = ""
    }
    companion object {
        /** User content that must never vanish on update (v2.95
         *  phone report: configs/subscriptions/settings reset
         *  after updating to v2.94). */
        @JvmStatic fun hasUserContent(d: Data?): Boolean {
            if (d == null) return false
            return (((d)!!.profiles?.isNotEmpty() == true)
                || ((d)!!.subscriptions?.isNotEmpty() == true)
                || ((d)!!.rules?.isNotEmpty() == true)
                || ((d)!!.freeProfiles?.isNotEmpty() == true)
                || !((d)!!.selectedId).isNullOrEmpty()
                || (((d)!!.perApp != null) && ((((d)!!.perApp!!.packages)!!.isNotEmpty()
                    || !(Routing.PER_APP_OFF)!!.equals(((d)!!.perApp)!!.mode)))))
        }
        /** Count of user records for partial-drop detection. */
        @JvmStatic fun userRecordCount(d: Data?): Int {
            if (d == null) return 0
            return ((d)!!.profiles?.size ?: 0)
                + ((d)!!.subscriptions?.size ?: 0)
                + ((d)!!.rules?.size ?: 0)
                + ((d)!!.freeProfiles?.size ?: 0)
        }
        /** Typed settings validation (v3.01, ali pc persistence
         *  gap): a snapshot/restore entry whose type does not
         *  match the type the app reads for that key is dropped
         *  instead of resurrecting a ClassCastException on open.
         *  Unknown keys keep only scalar prefs types. */
        private val BOOL_SETTING_KEYS: Set<String> = setOf("allGroupTab", "autoDeleteInvalid", "autoReconnect", "autoSort", "autoTestAfterUpdate", "blockAds", "blockAdult", "blockQuic", "connectAfterBoot", "deleteConfirm", "dnsParallel", "dnsServeStale", "dnsValidateRegion", "dynamicColor", "dynamicPort", "exitIpAuto", "fakeDns", "firstRunGuideSeen", "fragmentEnabled", "hevTun", "httpProxyVpn", "ipv6", "iranBypass", "killSwitch", "lanBypass", "lanShare", "lastUpdateLatest", "taskerEnabled", "localDns", "localProxy", "notifPermAsked", "notifSpeed", "preferIpv6", "proxyOnly", "sniffing", "sniffingRouteOnly", "socksUdp", "speedFixV220", "twoColumn", "updatePrerelease", "wasConnected")
        private val INT_SETTING_KEYS: Set<String> = setOf("aetherListenPort", "concurrentTests", "healthIntervalSec", "httpPort", "hysteriaHopInterval", "leastLoadInterval", "leastLoadSampling", "leastLoadTimeout", "maxRetries", "mtu", "observatoryInterval", "schemaVersion", "scrollY", "serverLimit", "socksPort", "tab")
        private val LONG_SETTING_KEYS: Set<String> = setOf("lastUpdateCheckMs", "updateIntervalHours", "wasConnectedAtMs")
        private val STR_SETTING_KEYS: Set<String> = setOf("appearance", "balancerStrategy", "chainProfileId", "collapsedGroups", "connInfoUrl", "dataEnc", "dataEncBackup", "dataEncBackup2", "dataEncBackup3", "dataEncCorrupt", "dataEncCorrupt2", "dataEncCorrupt3", "dataEncPrev", "dataPlain", "dataPlainCorrupt", "dataPlainCorrupt2", "dataPlainCorrupt3", "decoyMethod", "decoySni", "dialMode", "directDns", "dns", "dnsHosts", "dnsMode", "domainStrategy", "favoriteIds", "fragmentDelays", "fragmentLengths", "fragmentPackets", "freeSources", "geoSource", "launcherIcon", "leastLoadMethod", "logLevel", "mitmCertConfirmedFp", "observatoryType", "pendingApkName", "pendingApkRecord", "pendingApkSha", "pendingApkVc", "pendingUpdateTag", "profiles", "realDelayUrl", "selected", "serverGroupMode", "serverSort", "subUrl", "theme", "themeId", "vpnDns", "vpnIfaceAddr", "wasConnectedProfileId")
        @JvmStatic fun typedSettingValid(key: String?, value: Any?): Boolean {
            if (key == null || value == null) return false
            return when {
                BOOL_SETTING_KEYS.contains(key) -> value is Boolean
                INT_SETTING_KEYS.contains(key) -> value is Int
                LONG_SETTING_KEYS.contains(key) -> value is Long || value is Int
                STR_SETTING_KEYS.contains(key) -> value is String
                else -> value is String || value is Boolean
                    || value is Int || value is Long || value is Float
            }
        }
        /** Settings-snapshot key filter (v3.01): secrets and consent
         *  keys are never copied to the second prefs file. */
        /** Snapshot integrity checksum (item 68): a torn
         *  clear+rewrite is detected and never restored. */
        @JvmStatic fun snapshotChecksum(m: Map<String?, *>?): String {
            if (m == null) return ""
            var keys = m.keys.filter { it != null && it != "__snapshot_checksum" }
                .map { it!! }.sorted()
            var sb = StringBuilder()
            for (k in keys) {
                // Typed + length-prefixed (reaudit 66): plain
                // "k=v" lines collided across types ("1" vs 1)
                // and across embedded '=' / newline in values,
                // so a torn snapshot could checksum-match.
                val v = m[k]
                val vs = v?.toString() ?: ""
                sb.append(k.length).append(':').append(k)
                    .append(v?.javaClass?.name ?: "null")
                    .append(':').append(vs.length).append(':')
                    .append(vs).append("\n")
            }
            var md = java.security.MessageDigest.getInstance("SHA-256")
            return md.digest(sb.toString().toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
        }
        @JvmStatic fun snapshotKeyAllowed(key: String?): Boolean {
            if (key == null) return false
            val k = key.lowercase(java.util.Locale.ROOT)
            // NB: not contains("pass") — that also blocked the
            // legitimate iranBypass/lanBypass settings (qa v3.01).
            // Dead (resetDeletedPrefs), consent and transient
            // state keys never enter/return from the snapshot
            // (audit v3.02): restoring them resurrects deleted
            // features, per-profile consent, was-connected state
            // and stale update/tab/scroll state.
            val dead = setOf("icon", "blockscreenshots",
                "clipboardautoclear", "dnspool", "dnsgroupmode",
                "dnsbypassiffailed", "keeptop", "balancerregion",
                "lanuser", "chainexitprofileid", "updatestate",
                "ciphersuites", "fingerprint", "alpn", "echconfig",
                "mitmcertconfirmedfp", "notifpermasked",
                "wasconnected", "wasconnectedatms",
                "wasconnectedprofileid", "tab", "scrolly",
                "lastupdatecheckms", "lastupdatelatest",
                "pendingapkname", "pendingapkrecord",
                "pendingapksha", "pendingapkvc", "pendingupdatetag",
                "speedfixv220", "chainprofileid",
                // One-time auto-connect nonce + crash markers
                // (audit v3.04): copying them froze the settings
                // snapshot forever (consumed nonce missing from
                // main blocked every replace) and restore could
                // resurrect a consumed nonce / stale crash state.
                "proxyonly", "lanshare", "httpproxyvpn",
                "degradedstatus", "profileslegacypreserved",
                "suburllegacypreserved",
                "autoconnectnonce", "autoconnectnonceatms",
                "lastcrashatms", "lastcrashtype")
            return !(k == "__snapshot_checksum"
                || k.startsWith("data") || k.endsWith("enc")
                || k == "profiles" || k == "suburl"
                || k == "proxypass" || k.contains("password")
                || k.contains("secret")
                || k.contains("token") || k.contains("credential")
                || k.startsWith("allowinsecure")
                || k.startsWith("renewalnotify")
                || dead.contains(k)
                || k == "proxyuser")
        }
        /** Snapshot replace decision (v3.01): a partial reset must
         *  not overwrite a healthy snapshot. Replace only when main
         *  is at least as rich as the snapshot (or no snapshot). */
        /** Degraded load statuses (v3.02): the view being served
         *  is a recovery copy, not the stored blob; saves from it
         *  must stay anti-wipe guarded on every Store instance. */
        @JvmStatic fun isDegradedStatus(status: String?): Boolean {
            return "decrypt-failed" == status || "corrupt" == status
                || "restored-backup" == status || "wipe-blocked" == status
                || "degraded-readonly" == status || "recovered-prev" == status
                || "plaintext-legacy" == status
        }
        /** Explicit read-only degraded states (v3.04, ali pc
         *  2be12813): the stored primary blob is unreadable or
         *  the served view is a recovery copy, so a routine
         *  save (adding/editing a config, autosave, fetcher
         *  merge) must never overwrite the primary blob. The
         *  load statuses themselves stay the long-standing
         *  decrypt-failed/corrupt/restored-backup values the
         *  UI already maps to honest text; this predicate is
         *  the explicit read-only contract. A partially
         *  dropped record in an otherwise decryptable,
         *  non-corrupt blob is NOT read-only here: it keeps
         *  the preserve-then-save path, or one bad record
         *  (e.g. a disabled catch-all rule) would trap the
         *  user in a permanently read-only app. */
        @JvmStatic fun isReadOnlyDegradedStatus(status: String?): Boolean {
            return "decrypt-failed" == status || "corrupt" == status
                || "restored-backup" == status
                || "degraded-readonly" == status
                || "plaintext-legacy" == status
        }
        /** Routine-save gate (v3.04): blocked when this
         *  instance or the process cache saw a degraded load,
         *  or when probing the stored primary blob right now
         *  finds it unreadable/degraded — a fresh Store
         *  instance that never loaded (status "keystore" from
         *  mere key presence) cannot bypass the block. Adding
         *  a config to an empty/recovery view is blocked
         *  exactly like an empty autosave: content in [next]
         *  does not make overwriting safe. */
        @JvmStatic fun saveBlockedDegraded(status: String?,
                cachedStatus: String?, primaryDegraded: Boolean): Boolean {
            return primaryDegraded || isDegradedStatus(status)
                || isDegradedStatus(cachedStatus)
        }
        /** Backup/corrupt generation keys (v3.04): generation 1
         *  keeps the historic key name so older builds and the
         *  existing restore path keep working; 2/3 are the
         *  older rotations a single-slot backup used to lose. */
        @JvmField val BACKUP_KEYS: Array<String> = arrayOf(
            "dataEncPrev", "dataEncBackup", "dataEncBackup2", "dataEncBackup3")
        @JvmField val CORRUPT_KEYS: Array<String> = arrayOf(
            "dataEncCorrupt", "dataEncCorrupt2", "dataEncCorrupt3")
        @JvmField val PLAIN_CORRUPT_KEYS: Array<String> = arrayOf(
            "dataPlainCorrupt", "dataPlainCorrupt2", "dataPlainCorrupt3")
        /** Pure plan for the encrypted-only legacy purge
         *  (vc31300 QA): for each plaintext corrupt raw, -2 =
         *  already represented encrypted (or a duplicate plain
         *  raw) so the plain key may be removed with no write,
         *  >=0 = free CORRUPT_KEYS slot to write it encrypted,
         *  -1 = no free slot, keep the plaintext. Never evicts
         *  an existing encrypted corrupt generation: rotating
         *  each plain raw in one by one pushed distinct older
         *  encrypted generations out, and a crash/retry
         *  re-encrypted under a fresh IV so exact-string dedupe
         *  never matched and rotated again. Dedupe is by
         *  decrypted plaintext instead. */
        @JvmStatic fun corruptPurgePlan(existingRaw: List<String?>?,
                existingPlain: List<String?>?,
                plainRaws: List<String?>?): List<Int> {
            var out: MutableList<Int> = ArrayList<Int>()
            if (plainRaws == null) return out
            var seen: MutableSet<String> = HashSet<String>()
            if (existingPlain != null) {
                for (v in existingPlain) if (v != null) seen.add(v)
            }
            var free: MutableList<Int> = ArrayList<Int>()
            if (existingRaw != null) {
                for (i in existingRaw.indices) {
                    if (existingRaw[i] == null) free.add(i)
                }
            }
            for (raw in plainRaws) {
                if (raw == null) { out.add(-2); continue }
                if (seen.contains(raw)) { out.add(-2); continue }
                seen.add(raw)
                if (free.isEmpty()) out.add(-1)
                else out.add(free.removeAt(0))
            }
            return out
        }
        const val MAX_GENERATIONS: Int = 4
        /** Pure generation rotation (v3.04): [prev] becomes
         *  generation 1, existing generations shift down, the
         *  oldest falls off. A null/empty/already-present
         *  [prev] changes nothing, so repeated blocked saves
         *  or re-saves of identical content never push a
         *  distinct older generation out. Result is always
         *  exactly [MAX_GENERATIONS] slots (null = empty). */
        @JvmStatic fun rotatedGenerations(current: List<String?>?,
                prev: String?): List<String?> {
            val cur = ArrayList<String?>()
            for (i in 0 until MAX_GENERATIONS) {
                cur.add(if (current != null && i < current.size)
                    current[i] else null)
            }
            if (prev.isNullOrEmpty() || cur.contains(prev)) return cur
            val out = ArrayList<String?>()
            out.add(prev)
            for (i in 0 until MAX_GENERATIONS - 1) out.add(cur[i])
            return out
        }
        /** Encode→decode roundtrip gate (v3.04): the exact JSON
         *  about to be committed must decode back to the same
         *  user records, or the save is refused before any
         *  write instead of silently truncating/dropping on
         *  the next restart (caps, duplicate ids, oversize
         *  params, stale profile identity). Returns "" when
         *  the roundtrip is exact, else a category-only
         *  reason (never record content). Free-cache metadata
         *  timestamps/error text are excluded: decode clamps
         *  them by design and refusing a whole save over an
         *  error string would lose real records. Settings are
         *  compared after the backup allowlist encode applies. */
        @JvmStatic fun roundtripMismatch(d: Data?, json: String?): String {
            if (d == null || json == null) return "null"
            if (json.length > MAX_BLOB_CHARS) return "too-large"
            if (isFutureVersion(json)) return "future-version"
            if (isCorrupt(json)) return "corrupt"
            val back = decode(json) ?: return "decode-null"
            if (back.futureVersion) return "future-version"
            // qa v3.04: a pre-existing dropped/disabled record
            // (legacy invalid rule, oversize param) must not trap
            // every save/import forever. Identity comparison
            // below still refuses real record loss; dropped
            // content is preserved in corrupt generations by
            // the caller before rewriting the truncated view.
            fun profIds(list: MutableList<Profile?>?): List<String?>? {
                if (list == null) return emptyList()
                val ids = ArrayList<String?>()
                for (p in list) ids.add(p?.id)
                return ids
            }
            if (profIds(d.profiles) != profIds(back.profiles))
                return "profiles"
            if (profIds(d.freeProfiles) != profIds(back.freeProfiles))
                return "freeProfiles"
            val subIds = ArrayList<String?>()
            for (s in d.subscriptions!!) subIds.add(s?.id)
            val backSubIds = ArrayList<String?>()
            for (s in back.subscriptions!!) backSubIds.add(s?.id)
            if (subIds != backSubIds) return "subscriptions"
            val ruleIds = ArrayList<String?>()
            for (r in d.rules!!) ruleIds.add(r?.id)
            val backRuleIds = ArrayList<String?>()
            for (r in back.rules!!) backRuleIds.add(r?.id)
            if (ruleIds != backRuleIds) return "rules"
            if ((d.selectedId ?: "") != (back.selectedId ?: ""))
                return "selectedId"
            val pa = d.perApp ?: Routing.PerApp()
            val backPa = back.perApp ?: Routing.PerApp()
            if (Routing.normalizePerAppMode(pa.mode)
                    != Routing.normalizePerAppMode(backPa.mode)
                || (pa.packages ?: emptyList<String?>())
                    != (backPa.packages ?: emptyList<String?>()))
                return "perApp"
            if (filterBackupSettings(d.settings)
                    != filterBackupSettings(back.settings))
                return "settings"
            return ""
        }
        @JvmStatic fun roundtripOk(d: Data?, json: String?): Boolean {
            return roundtripMismatch(d, json).isEmpty()
        }

        /** Backup export allowlist (v3.02): a restored-backup /
         *  degraded view must never be exported as a complete
         *  backup. legacy-pending is a rescue export of data
         *  that exists nowhere else. */
        @JvmStatic fun isExportableStatus(status: String?): Boolean {
            return "keystore" == status || "legacy-pending" == status
        }
        /** Snapshot-eligible entry count (v3.02): both sides of
         *  the snapshot/restore comparison count only keys that
         *  may enter the snapshot with a valid type, so excluded
         *  blobs/consents cannot inflate the main side. */
        @JvmStatic fun snapshotEligibleCount(m: Map<String?, *>?): Int {
            if (m == null) return 0
            var n = 0
            for ((k, v) in m) {
                if (snapshotKeyAllowed(k) && typedSettingValid(k, v)) n++
            }
            return n
        }
        /** Restore gate (v3.02): restore when a real snapshot
         *  exists and main is missing eligible settings the
         *  snapshot has; never when main is already as rich. */
        /** Main prefs are the live, intact store (v3.04 P0):
         *  schema marker plus a data blob are present, so a
         *  settings key missing from main was deleted on
         *  purpose (or by the app), not lost to a reset. The
         *  snapshot must follow main then, deletions included,
         *  instead of resurrecting the deleted key on a later
         *  restore. A reset/partial main has neither marker.
         *  Legacy blob keys are read as existence markers only;
         *  nothing plaintext is written here. */
        @JvmStatic fun snapshotMainAuthoritative(main: Map<String?, *>?): Boolean {
            if (main == null) return false
            val schema = main["schemaVersion"]
            if (schema !is Int || schema != 2) return false
            for (k in listOf("dataEnc", "dataPlain", "profiles")) {
                val v = main[k]
                if (v is String && v.isNotEmpty()) return true
            }
            return false
        }
        @JvmStatic fun shouldRestoreSettings(main: Map<String?, *>?, bak: Map<String?, *>?): Boolean {
            if (snapshotMainAuthoritative(main)) return false
            if (bak == null) return false
            // Authoritative main (schema + blob): a missing key
            // was deleted on purpose, never restored (v3.04 P0).
            if (snapshotMainAuthoritative(main)) return false
            // Union (qa v3.02 + v3.03 phone): restore fills
            // missing keys only. A live initialized prefs that
            // deliberately deleted a key must not resurrect it,
            // but a missing theme/language/appearance/font key
            // (partial reset, equal counts) always restores.
            val mainN = snapshotEligibleCount(main)
            val bakN = snapshotEligibleCount(bak)
            var missing = false
            var missingCore = false
            for ((k, v) in bak) {
                if (snapshotKeyAllowed(k) && typedSettingValid(k, v)
                    && (main == null || !main.containsKey(k))) {
                    missing = true
                    if (k in setOf("theme", "themeId", "appearance",
                            "language"))
                        missingCore = true
                }
            }
            if (!missing) return false
            return missingCore || mainN < 5 || main == null
                || !main.containsKey("schemaVersion")
                || mainN * 2 < bakN
        }
        /** Content-aware snapshot replace (audit v3.02): replace
         *  when main is rich and loses no snapshot key (values
         *  may change freely, so a stale snapshot refreshes);
         *  a main that lost keys looks like a partial reset and
         *  must not overwrite the healthy snapshot. Intentional
         *  deletions go through Store's forced refresh. */
        @JvmStatic fun snapshotShouldReplace(
            main: Map<String?, *>?, bak: Map<String?, *>?): Boolean {
            // Authoritative main replaces the snapshot even when
            // smaller because keys were deleted (v3.04 P0).
            if (snapshotMainAuthoritative(main)) return true
            val mainN = snapshotEligibleCount(main)
            if (mainN < 5) return false
            // Identical eligible content: no rewrite (qa v3.02).
            if (snapshotEligibleMap(main) == snapshotEligibleMap(bak))
                return false
            if (snapshotEligibleCount(bak) < 5) return true
            if (main == null || bak == null) return false
            var missing = 0
            for ((k, v) in bak) {
                if (snapshotKeyAllowed(k) && typedSettingValid(k, v)
                    && !main.containsKey(k)) missing++
            }
            if (missing == 0) return true
            // Transient consumption (audit v3.04): main is a
            // strict subset of the snapshot missing at most 2
            // keys (e.g. a one-time key just consumed) and gained
            // no replacement keys — that must not freeze the
            // snapshot. A partial reset that lost a key and
            // gained new defaults still blocks.
            var extra = 0
            for ((k, v) in main) {
                if (snapshotKeyAllowed(k) && typedSettingValid(k, v)
                    && !bak.containsKey(k)) extra++
            }
            return missing <= 2 && extra == 0
                && mainN >= snapshotEligibleCount(bak) - 2
        }
        /** Delete-all-configs (audit v3.02): profiles emptied
         *  while subs/rules/free remain is still a healthy
         *  delete-all for the rotated slots; keeping the
         *  outgoing blob there resurrects deleted profiles on
         *  the next corrupt-main recovery. */
        @JvmStatic fun profilesDeletedAll(existing: Data?, next: Data?,
                                         loadBad: Boolean): Boolean {
            return !loadBad && existing != null && next != null
                && ((existing)!!.profiles)!!.isNotEmpty()
                && ((next)!!.profiles)!!.isEmpty()
        }
        /** Legacy/plain cleanup safety (audit v3.02): the
         *  original may only be deleted when the surviving
         *  copy decoded with no dropped records and holds at
         *  least as many user records. */
        @JvmStatic fun legacyCleanupSafe(surviving: Data?,
                                         original: Data?): Boolean {
            if (surviving == null || surviving.futureVersion) return false
            if (surviving.droppedRecords > 0) return false
            if (original == null) return true
            if (original.droppedRecords > 0) return false
            // Per-section containment (audit v3.04 third pass):
            // a mere record-count comparison let a surviving
            // copy with the same count but different records /
            // per-app mode / selection / settings delete the
            // only complete original.
            if (!containsAllUserIds(original, surviving)) return false
            // Per-section record counts too: duplicate-id
            // records are still records cleanup must not lose.
            if (surviving.profiles!!.size < original.profiles!!.size
                || surviving.subscriptions!!.size
                    < original.subscriptions!!.size
                || surviving.rules!!.size < original.rules!!.size
                || surviving.freeProfiles!!.size
                    < original.freeProfiles!!.size) return false
            val oPa = original.perApp
            val sPa = surviving.perApp
            if (oPa != null) {
                if (sPa == null) return false
                if (!Routing.normalizePerAppMode(oPa.mode)
                        .equals(Routing.normalizePerAppMode(sPa.mode)))
                    return false
                if (!Routing.normalizePerAppMode(oPa.lastMode)
                        .equals(Routing.normalizePerAppMode(sPa.lastMode)))
                    return false
                val sPkgs = (sPa.packages ?: emptyList())
                    .filterNotNull().toSet()
                if (!sPkgs.containsAll(
                        (oPa.packages ?: emptyList()).filterNotNull()))
                    return false
            }
            val oSel = original.selectedId ?: ""
            if (oSel.isNotEmpty()
                && !oSel.equals(surviving.selectedId ?: ""))
                return false
            if (original.settings != null) {
                for ((k, v) in original.settings!!) {
                    if (k == null) continue
                    if (!v.equals(surviving.settings?.get(k)))
                        return false
                }
            }
            return true
        }
        /** Rescue export (audit v3.02): a degraded recovery view
         *  with real content may be exported as a rescue backup
         *  (it may be the only readable copy); an empty failed
         *  view and future-version never may. Normal export
         *  stays isExportableStatus-only. */
        @JvmStatic fun isRescueExportableStatus(status: String?,
                                                d: Data?): Boolean {
            if (isExportableStatus(status)) return hasUserContent(d)
            if (status != "restored-backup" && status != "recovered-prev"
                && status != "corrupt") return false
            return hasUserContent(d)
        }
        /** Records encode() would silently cut (audit v3.02). */
        @JvmStatic fun overCapCount(d: Data?): Int {
            if (d == null) return 0
            var n = 0
            n += maxOf(0, ((d)!!.profiles)!!.size - MAX_PROFILES)
            n += maxOf(0, ((d)!!.subscriptions)!!.size - MAX_SUBSCRIPTIONS)
            n += maxOf(0, ((d)!!.rules)!!.size - MAX_RULES)
            n += maxOf(0, ((d)!!.freeProfiles)!!.size - MAX_FREE)
            n += maxOf(0, ((d)!!.settings)!!.size - 300)
            if ((d)!!.perApp != null) {
                n += maxOf(0, (((d)!!.perApp)!!.packages)!!.size - 500)
            }
            return n
        }
        /** Subscription field over its decode cap (audit
         *  v3.02): saving it would silently truncate on the
         *  next decode, so save paths refuse it up front. */
        @JvmStatic fun subscriptionFieldOverCap(s: Subscription?): Boolean {
            if (s == null) return false
            fun over(v: String?, max: Int): Boolean =
                v != null && v.length > max
            // lastError is diagnostic only: decode truncation
            // is counted, but it must never block saving state.
            if (over(s.url, Subscription.MAX_URL_CHARS)
                || over(s.title, 120) || over(s.announce, 500)
                || over(s.supportUrl, 500)
                || over(s.webPageUrl, 500)
                || over(s.quotaPeriod, 64) || over(s.userTitle, 120)
                || over(s.userAgent, 256) || over(s.filterInclude, 512)
                || over(s.filterExclude, 512)
                || over(s.filterRegexInclude, 512)
                || over(s.filterRegexExclude, 512)
                || over(s.overrideAddress, 256)
                || over(s.fetchProxyId, 128)
                || over(s.exitProxyId, 128)) return true
            if ((s.customHeaders)!!.size > 32) return true
            for ((k, v) in (s.customHeaders)!!) {
                if (over(k, 128) || over(v, 1024)) return true
            }
            return false
        }
        /** Export encode (audit v3.02): fail loudly instead of
         *  truncating over-cap lists and reporting success. */
        @JvmStatic fun encodeChecked(d: Data?): String? {
            if (d != null && d.droppedRecords > 0) {
                throw IllegalStateException(
                    "export refused: droppedRecords=" + d.droppedRecords)
            }
            val over = overCapCount(d)
            if (over > 0) {
                throw IllegalStateException(
                    "export refused: over-cap records=" + over)
            }
            return encode(d)
        }
        /** Backup section replace (audit v3.02): a section the
         *  backup actually carries replaces the current one
         *  even when empty, so an import can clear rules /
         *  per-app / free cache; an absent section (old backup)
         *  never wipes. Profiles/subscriptions keep merge
         *  semantics in the caller. */
        @JvmStatic fun applyBackupSections(cur: Data?, incoming: Data?) {
            if (cur == null || incoming == null) return
            if (incoming.hasRules) {
                ((cur)!!.rules)!!.clear()
                // Copy, never alias (reaudit 66): shared Rule
                // objects let later edits to the incoming
                // backup mutate live data (and vice versa).
                for (r in ((incoming)!!.rules
                        ?: ArrayList<Routing.Rule?>())) {
                    if (r != null) ((cur)!!.rules)!!.add(
                        Routing.Rule.fromMap((r)!!.toMap()))
                }
            }
            if (incoming.hasPerApp) {
                (cur)!!.perApp = if ((incoming)!!.perApp == null)
                    Routing.PerApp() else ((incoming)!!.perApp)!!.copy()
            }
            if (incoming.hasFree) {
                (cur)!!.freeProfiles = ArrayList<Profile?>()
                if ((incoming)!!.freeProfiles != null) {
                    for (p in (incoming)!!.freeProfiles!!) {
                        if (p != null) ((cur)!!.freeProfiles)!!.add(p.copy())
                    }
                }
                (cur)!!.freeUpdatedAt = (incoming)!!.freeUpdatedAt
                (cur)!!.freeLastError = (incoming)!!.freeLastError
            }
        }
        /** Delete-all must not resurrect (v3.02): a healthy save
         *  with no user content clears the rotated backup. */
        @JvmStatic fun shouldClearBackup(next: Data?, loadBad: Boolean): Boolean {
            return !loadBad && !hasUserContent(next)
        }
        /** Core user records (qa v3.03 phone P0): free-cache and
         *  a stale selectedId are bookkeeping, not user content;
         *  they must not make an empty degraded view look rich. */
        @JvmStatic fun userCoreCount(d: Data?): Int {
            if (d == null) return 0
            return ((d)!!.profiles?.size ?: 0) + ((d)!!.subscriptions?.size ?: 0)
                + ((d)!!.rules?.size ?: 0)
        }
        /** A healthy-but-empty main must not hide a richer rotated
         *  copy forever (qa v3.03 phone: configs gone again while
         *  Prev/Backup may still hold them). */
        @JvmStatic fun richerRecovery(main: Data?, recovery: Data?): Boolean {
            if (userCoreCount(recovery) == 0) return false
            if (userCoreCount(main) == 0) return true
            return ((main != null) && ((main)!!.droppedRecords > 0)
                && userCoreCount(recovery) > userCoreCount(main))
        }
        /** Rotating an empty outgoing blob over a rich Prev slot
         *  destroys the last recovery copy (qa v3.03). */
        @JvmStatic fun rotatePrevAllowed(outgoing: Data?, currentPrev: Data?): Boolean {
            return hasUserContent(outgoing) || !hasUserContent(currentPrev)
        }
        /** Encode/decode round-trip (qa v3.03 counts +
         *  qa v3.04 identity gate). */
        @JvmStatic fun roundTripOk(d: Data?): Boolean {
            if (d == null) return false
            return roundtripOk(d, encode(d))
        }
        /** Delete-all-configs with other content remaining
         *  (audit v3.02 DATA): emptying any user section on a
         *  healthy load must scrub the rotated slots, or a
         *  later corrupt-main restore resurrects the deleted
         *  profiles/subscriptions/rules/free cache even though
         *  shouldClearBackup stays false because other
         *  sections remain. */
        @JvmStatic fun rotatedSlotsNeedScrub(existing: Data?,
                next: Data?, loadBad: Boolean): Boolean {
            if (loadBad || existing == null || next == null) return false
            if (next.droppedRecords > 0) return false
            fun emptied(before: List<*>?, after: List<*>?): Boolean =
                !before.isNullOrEmpty() && after.isNullOrEmpty()
            return emptied(existing.profiles, next.profiles)
                || emptied(existing.subscriptions, next.subscriptions)
                || emptied(existing.rules, next.rules)
                || emptied(existing.freeProfiles, next.freeProfiles)
        }
        /** Rescue export (audit v3.02 DATA): a degraded
         *  recovery view may be exported after explicit user
         *  confirmation instead of having no rescue path at
         *  all; a clean view with dropped records still may
         *  not pass as a complete backup. */
        @JvmStatic fun isRescueExportStatus(status: String?): Boolean {
            return isDegradedStatus(status)
        }
        @JvmStatic fun exportAllowed(status: String?,
                droppedRecords: Int): Boolean {
            return (isExportableStatus(status) && droppedRecords == 0)
                || isRescueExportStatus(status)
        }
        /** Background autosave must not cement a recovery view
         *  over a still-present unreadable main blob (audit
         *  v3.02 DATA): free/subscription/ping autosaves are
         *  blocked while degraded; when the main blob is
         *  absent the recovery copy becoming main is the
         *  repair itself and stays allowed. User-initiated
         *  saves and backup import remain the explicit path. */
        @JvmStatic fun backgroundSaveBlocked(status: String?,
                mainBlobPresent: Boolean): Boolean {
            return isDegradedStatus(status) && mainBlobPresent
        }
        /** First over-cap section name, or null (audit v3.02
         *  DATA): encode caps lists for the store blob, so
         *  save/export must refuse explicitly instead of
         *  silently truncating and reporting success. */
        @JvmStatic fun overCapSection(d: Data?): String? {
            if (d == null) return null
            fun over(list: List<*>?, cap: Int): Boolean =
                (list?.count { it != null } ?: 0) > cap
            return when {
                over(d.profiles, MAX_PROFILES) -> "profiles"
                over(d.subscriptions, MAX_SUBSCRIPTIONS) -> "subscriptions"
                over(d.rules, MAX_RULES) -> "rules"
                over(d.freeProfiles, MAX_FREE) -> "freeProfiles"
                else -> null
            }
        }
        /** Eligible snapshot entries of a prefs map. */
        @JvmStatic fun snapshotEligibleMap(m: Map<String?, *>?):
                Map<String, Any> {
            val out = LinkedHashMap<String, Any>()
            if (m != null) for ((k, v) in m) {
                if (k != null && v != null && snapshotKeyAllowed(k)
                    && typedSettingValid(k, v)) out[k] = v
            }
            return out
        }

        /** Empty-save block (qa v3.02): an empty view must never
         *  be persisted when the load was degraded OR the stored
         *  encrypted blob exists but could not be read at all
         *  (fresh Store instance that never loaded, status still
         *  reporting "keystore"): cementing emptiness would bury
         *  the preserved blob/backup behind a healthy empty main. */
        @JvmStatic fun emptySaveBlocked(loadBad: Boolean, next: Data?,
                                        unreadableBlob: Boolean): Boolean {
            // Free-cache/selectedId bookkeeping is not user
            // content (qa v3.03 phone P0).
            return (loadBad || unreadableBlob) && userCoreCount(next) == 0
        }
        @JvmStatic fun snapshotShouldReplace(mainSize: Int, snapSize: Int): Boolean {
            if (mainSize < 5) return false
            if (snapSize < 5) return true
            return mainSize >= snapSize
        }
        /** True when persisting [next] would wipe stored user
         *  content because the previous load failed / dropped
         *  records. A healthy load followed by the user deleting
         *  everything is allowed (loadBad=false, dropped=0). */
        @JvmStatic fun saveWouldWipe(existing: Data?, next: Data?, loadBad: Boolean): Boolean {
            // Decode dropped records on either side and the next
            // view has no core records: the true stored count is
            // unknown, so cementing it is a wipe even when the
            // decoded existing view also looks empty (qa v3.03).
            if (userCoreCount(next) == 0
                && (((existing != null) && ((existing)!!.droppedRecords > 0))
                    || ((next != null) && ((next)!!.droppedRecords > 0)))) return true
            if (!hasUserContent(existing)) return false
            val bad = loadBad || ((next != null) && ((next)!!.droppedRecords > 0))
                || ((existing != null) && ((existing)!!.droppedRecords > 0))
            if (!bad) return false
            if (!hasUserContent(next)) return true
            // Per-category drop after a bad load (v3.03, P0):
            // aggregate counting let every user profile vanish
            // while free-cache records kept the total up, and a
            // half drop passed. Any category shrinking in a
            // degraded view is a wipe, not an edit.
            val e = existing!!; val n = next!!
            // qa v3.03 F3: losing per-app selection or the
            // selected station in a degraded view is also a wipe.
            if (((e.perApp?.packages?.size ?: 0) > (n.perApp?.packages?.size ?: 0))) return true
            if (!((e.selectedId ?: "").isEmpty()) && ((n.selectedId ?: "").isEmpty())) return true
            // Identity, not just size (ali pc vc31900): in a
            // degraded/dropped view a same-size replacement
            // with different record ids silently overwrites
            // stored records the view never held. Healthy
            // loads return above, so legitimate user delete /
            // replacement stays allowed.
            if (!containsAllUserIds(e, n)) return true
            return (n.profiles?.size ?: 0) < (e.profiles?.size ?: 0)
                || (n.subscriptions?.size ?: 0) < (e.subscriptions?.size ?: 0)
                || (n.rules?.size ?: 0) < (e.rules?.size ?: 0)
                || (n.freeProfiles?.size ?: 0) < (e.freeProfiles?.size ?: 0)
        }
        /** Recovery choice (P0 overnight data loss, v3.02):
         *  slots are candidate JSON blobs in priority order
         *  (current, plain, prev, backup, snapshot); null means
         *  absent/undecryptable (e.g. Keystore key lost/rotated,
         *  which makes EVERY keystore-encrypted slot unreadable
         *  at once). First healthy slot WITH user content wins;
         *  empty healthy only when no slot has content; corrupt
         *  and future-version never chosen. -1 = none. */
        @JvmStatic fun chooseRecoveryIndex(slots: List<String?>?): Int =
            chooseRecoveryIndex(slots, null)
        /** Freshest-healthy recovery (audit v3.04 third pass):
         *  rank by generation, then savedAtMs; slotGenerations
         *  (prefs stamps) cover legacy blobs whose JSON carries
         *  no generation. A newer empty/intentionally-deleted
         *  save beats an older rich copy (no resurrection);
         *  only on an exact stamp tie does content beat empty
         *  (legacy unstamped slots, P0 empty-never-hides-rich),
         *  then priority order. Corrupt/future never chosen. */
        @JvmStatic fun chooseRecoveryIndex(slots: List<String?>?,
                slotGenerations: List<Long?>?): Int {
            if (slots == null) return -1
            var best = -1
            var bestGen = -1L
            var bestAt = -1L
            var bestContent = false
            for (i in slots.indices) {
                val json = slots[i] ?: continue
                if (isCorrupt(json) || isFutureVersion(json)) continue
                val d = decode(json)
                val prefGen = slotGenerations?.getOrNull(i) ?: 0L
                val gen = maxOf(d!!.generation, prefGen)
                val at = d!!.savedAtMs
                val content = hasUserContent(d)
                val better = best < 0 || gen > bestGen
                    || (gen == bestGen && at > bestAt)
                    || (gen == bestGen && at == bestAt
                        && content && !bestContent)
                if (better) {
                    best = i; bestGen = gen; bestAt = at
                    bestContent = content
                }
            }
            return best
        }
        /** Recovery snapshot crypto (v3.02): AES-256-GCM under a
         *  random app-private key NOT in the Android Keystore,
         *  so it survives Keystore key loss/invalidation/
         *  rotation — the failure that made dataEnc +
         *  dataEncPrev + dataEncBackup unreadable together.
         *  Blob = 12-byte IV || ciphertext. Pure JVM-testable. */
        @JvmStatic fun snapshotEncrypt(key: ByteArray?, plain: String?): ByteArray? {
            if (key == null || plain == null) return null
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(javax.crypto.Cipher.ENCRYPT_MODE,
                javax.crypto.spec.SecretKeySpec(key, "AES"))
            val iv = cipher.iv
            val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
            val out = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, out, 0, iv.size)
            System.arraycopy(ct, 0, out, iv.size, ct.size)
            return out
        }
        @JvmStatic fun snapshotDecrypt(key: ByteArray?, blob: ByteArray?): String? {
            if (key == null || blob == null || blob.size <= 12) return null
            return try {
                val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(javax.crypto.Cipher.DECRYPT_MODE,
                    javax.crypto.spec.SecretKeySpec(key, "AES"),
                    javax.crypto.spec.GCMParameterSpec(128, blob, 0, 12))
                String(cipher.doFinal(blob, 12, blob.size - 12), Charsets.UTF_8)
            } catch (e: Throwable) {
                null
            }
        }
        /** Read-only after a failed load (P0 v3.02 deep fix):
         *  if any stored blob exists and the load failed, NO
         *  automatic save may replace it — not empty, not
         *  partial auto-fetch content. Only a recovered state
         *  with at least the existing records may save. The
         *  earlier snapshot fix alone was insufficient: the
         *  snapshot only exists after a healthy load/save and
         *  anti-wipe needed provable existing content, so an
         *  auto-save after an empty failed load could still
         *  overwrite the only copy. */
        @JvmStatic fun saveBlockedAfterFailedLoad(
            loadBad: Boolean, storedBlobExists: Boolean,
            existing: Data?, next: Data?): Boolean =
            saveBlockedAfterFailedLoad(
                loadBad, storedBlobExists, existing, next, true)
        /** explicitUser=false is an autosave (fetcher/background):
         *  a degraded view is fully read-only for autosaves
         *  (audit v3.04) — even a superset autosave must not
         *  cement the recovery view over the stored blob.
         *  Explicit user saves may persist a recovered view
         *  only when it still contains every existing record
         *  id per section, or — when no slot/snapshot is
         *  readable at all (existing has no content) — when
         *  the user manually entered real records. An empty
         *  automatic view never cements. Backup import keeps
         *  its own confirmed path and does not use this guard. */
        @JvmStatic fun saveBlockedAfterFailedLoad(
            loadBad: Boolean, storedBlobExists: Boolean,
            existing: Data?, next: Data?,
            explicitUser: Boolean): Boolean {
            if (!loadBad || !storedBlobExists) return false
            if (hasUserContent(existing)) {
                if (!explicitUser) return true
                return !(hasUserContent(next)
                    && containsAllUserIds(existing, next))
            }
            // Nothing readable anywhere: manual real data is
            // the explicit way out; empty/free-cache-only
            // automatic views stay blocked.
            return !hasRealUserRecords(next)
        }
        /** Corrupt-blob preservation (audit v3.04): a preserved
         *  corrupt blob is never overwritten by a different one
         *  unless the candidate is richer (longer; blob length
         *  tracks record count for undecryptable data). The
         *  first/richest preserved copy survives for recovery. */
        @JvmStatic fun corruptBlobShouldReplace(
            existing: String?, candidate: String?): Boolean {
            if (candidate == null || candidate.isEmpty()) return false
            if (existing == null || existing.isEmpty()) return true
            if (existing == candidate) return false
            return candidate.length > existing.length
        }
        /** Real user records (audit v3.04): profiles/subs/rules
         *  the user created — not the auto-fetched free cache,
         *  not a bare selected id. */
        @JvmStatic fun hasRealUserRecords(d: Data?): Boolean {
            if (d == null) return false
            return d.profiles?.isNotEmpty() == true
                || d.subscriptions?.isNotEmpty() == true
                || d.rules?.isNotEmpty() == true
        }
        /** Per-section/id containment (audit v3.04): next holds
         *  every existing record id in every section (profiles,
         *  subscriptions, rules, free cache, per-app packages).
         *  A same-count replacement with different ids is a
         *  wipe, not a recovery. */
        @JvmStatic fun containsAllUserIds(
            existing: Data?, next: Data?): Boolean {
            if (existing == null) return true
            if (next == null) return false
            fun ids(xs: List<String?>?): Set<String> =
                (xs ?: emptyList()).filterNotNull().toSet()
            if (!ids(next.profiles?.map { it?.id })
                    .containsAll(ids(existing.profiles?.map { it?.id })))
                return false
            if (!ids(next.subscriptions?.map { it?.id })
                    .containsAll(ids(existing.subscriptions?.map { it?.id })))
                return false
            if (!ids(next.rules?.map { it?.id })
                    .containsAll(ids(existing.rules?.map { it?.id })))
                return false
            if (!ids(next.freeProfiles?.map { it?.id })
                    .containsAll(ids(existing.freeProfiles?.map { it?.id })))
                return false
            val exPkgs = existing.perApp?.packages ?: emptyList()
            val nxPkgs = next.perApp?.packages ?: emptyList()
            if (!ids(nxPkgs).containsAll(ids(exPkgs))) return false
            return true
        }
        /** One-time speed-fix migration decision (reaudit
         *  51): options() is a read path; it may only fill
         *  domainStrategy when the user has no stored value,
         *  never overwrite a chosen strategy. Returns the
         *  value to write, or null to write nothing. */
        @JvmStatic fun speedFixDomainStrategy(
                stored: String?, flagDone: Boolean): String? {
            if (flagDone) return null
            return if (stored.isNullOrEmpty()) "AsIs" else null
        }
        /** Live ids for allowInsecure pruning (reaudit 50):
         *  free-cache profiles are live too; pruning only
         *  main profiles deleted consent/pins of free
         *  profiles still in the cache. */
        @JvmStatic fun liveProfileIds(d: Data?): List<String?> {
            val out = ArrayList<String?>()
            if (d == null) return out
            for (p in (d.profiles ?: ArrayList<Profile?>()))
                if (p != null) out.add(p.id)
            for (p in (d.freeProfiles ?: ArrayList<Profile?>()))
                if (p != null) out.add(p.id)
            return out
        }
        @JvmStatic fun allowInsecureKey(profileId: String?): String? {
            return ("allowInsecureProfile:" + ((if ((profileId == null)) "" else profileId)))
        }
        /** TOFU pin captured under per-profile allowInsecure
         *  consent (vc32800); never in backup/export. */
        @JvmStatic fun allowInsecurePinKey(profileId: String?): String? {
            return ("allowInsecurePin:" + ((if ((profileId == null)) "" else profileId)))
        }
        /** Endpoint binding for a captured pin (table 33);
         *  never in backup/export, cleared with the pin. */
        @JvmStatic fun allowInsecurePinEndpointKey(
                profileId: String?): String? {
            return ("allowInsecurePinEndpoint:"
                + ((if ((profileId == null)) "" else profileId)))
        }
        /** Legacy plain backup may be deleted only after a
         *  verified encrypted copy exists (table 4):
         *  decrypted preservation equals the readable blob. */
        @JvmStatic fun plainBackupRemovalAllowed(plain: String?,
                decryptedPreserved: String?): Boolean =
            plain != null && decryptedPreserved != null
                && plain == decryptedPreserved
        @JvmStatic fun isUserAllowInsecurePinKey(k: String?): Boolean {
            return k != null && k.startsWith("allowInsecurePin:")
        }
        const val MAX_PROFILES: Int = 2000
        const val MAX_SUBSCRIPTIONS: Int = 200
        const val MAX_RULES: Int = 500
        const val MAX_FREE: Int = 1000
        const val MAX_BLOB_CHARS: Int = ((16 * 1024) * 1024)
        internal @JvmStatic fun copySub(s: Subscription?): Subscription? {
            return subFromMap(subToMap(s))
        }
        /** Ping encoding clamp: -2 untested, -1 failed, else 0..600000. */
        internal @JvmStatic fun clampPing(v: Long): Long {
            if (((v == (-(2)).toLong()) || (v == (-(1)).toLong()))) {
                return v
            }
            if ((v < (0).toLong())) {
                return (-(2)).toLong()
            }
            return Math.min(v, 600000L)
        }
        /** Settings keys a backup may carry/restore (allowlist, audit
             *  v2.23): a supplied backup must never silently enable
             *  allowInsecure, LAN sharing, proxy-only, kill-switch-off,
             *  attacker DNS/update/free-config sources, chain hops or
             *  credentials. Anything not listed is dropped on export AND
             *  import, so proxyPass can never leave in a backup either. */
        private val BACKUP_SETTINGS: MutableSet<String?>? = java.util.HashSet<String?>(java.util.Arrays.asList("appearance", "theme", "themeId", "dynamicColor", "language", "launcherIcon", "notifSpeed", "twoColumn", "serverGroupMode", "allGroupTab", "autoSort", "autoDeleteInvalid", "deleteConfirm", "favoriteIds", "firstRunGuideSeen", "iranBypass", "blockAds", "blockAdult", "blockQuic", "lanBypass", "ipv6", "preferIpv6", "mtu", "sniffing", "sniffingRouteOnly", "domainStrategy", "fakeDns", "localDns", "dnsParallel", "dnsServeStale", "localProxy", "socksUdp", "hevTun", "hevLogLevel", "hevTcpTimeoutSec", "hevUdpTimeoutSec", "observatoryType", "observatoryInterval", "logLevel", "balancerStrategy", "autoReconnect", "maxRetries", "healthIntervalSec", "concurrentTests", "fragmentEnabled", "fragmentPackets", "fragmentLengths", "fragmentDelays", "updateIntervalHours", "speedFixV220", "exitIpAuto", "updatePrerelease", "dnsValidateRegion", "leastLoadInterval", "leastLoadMethod", "leastLoadSampling", "leastLoadTimeout", "hysteriaHopInterval", "autoTestAfterUpdate", "dynamicPort", "userAssets"))
        // httpProxyVpn/aetherListenPort excluded (v2.80):
        // a foreign backup must not silently enable the
        // unauthenticated loopback HTTP proxy or pin ports.
        /** Empty-backup guard shared by paste/file import and apply
             *  (audit v2.53): the file path previously skipped it. */
        @JvmStatic fun isEmptyBackup(d: StoreData.Data?): Boolean {
            return ((d == null) || (((((((d)!!.profiles)!!.isEmpty() && ((d)!!.subscriptions)!!.isEmpty()) && ((d)!!.rules)!!.isEmpty()) && ((d)!!.settings)!!.isEmpty()) && ((((d)!!.freeProfiles == null) || ((d)!!.freeProfiles)!!.isEmpty()))) && ((((d)!!.perApp == null) || (((((d)!!.perApp)!!.packages)!!.isEmpty() && (Routing.PER_APP_OFF)!!.equals(((d)!!.perApp)!!.mode)) && !((Routing.PER_APP_DISALLOW)!!.equals(((d)!!.perApp)!!.lastMode)))))))
        }
        // A per-app mode with no packages is still a real
        // setting to restore (audit v2.54).
        /** Legacy ids mapping to more than one distinct profile
             *  (main or free): remapping would pick a wrong server. */
        @JvmStatic fun legacyAmbiguousIds(profiles: MutableList<Profile?>?, free: MutableList<Profile?>?): MutableSet<String?>? {
            var seen: MutableMap<String?, String?>? = LinkedHashMap<String?, String?>()
            var amb: MutableSet<String?>? = java.util.HashSet<String?>()
            var all: MutableList<Profile?>? = ArrayList<Profile?>()
            if ((profiles != null)) {
                (all)!!.addAll((profiles)!!)
            }
            if ((free != null)) {
                (all)!!.addAll((free)!!)
            }
            __loop5@ for (pr in (all)!!) {
                if ((pr == null)) {
                    continue@__loop5
                }
                var k: String? = (pr)!!.computeLegacyId()
                var prev: String? = (seen)!!.putIfAbsent(k, (pr)!!.id)
                if (((prev != null) && !((prev)!!.equals((pr)!!.id)))) {
                    (amb)!!.add(k)
                }
            }
            return amb
        }
        /** Unambiguous legacy -> canonical map (audit v2.53),
             *  shared by decode and Store pref remap. */
        @JvmStatic fun unambiguousLegacyMap(profiles: MutableList<Profile?>?, free: MutableList<Profile?>?): MutableMap<String?, String?>? {
            var amb: MutableSet<String?>? = legacyAmbiguousIds(profiles, free)
            var map: MutableMap<String?, String?>? = LinkedHashMap<String?, String?>()
            var all: MutableList<Profile?>? = ArrayList<Profile?>()
            if ((profiles != null)) {
                (all)!!.addAll((profiles)!!)
            }
            if ((free != null)) {
                (all)!!.addAll((free)!!)
            }
            __loop6@ for (pr in (all)!!) {
                if ((pr == null)) {
                    continue@__loop6
                }
                var k: String? = (pr)!!.computeLegacyId()
                if (!((amb)!!.contains((k)!!))) {
                    (map)!!.putIfAbsent(k, (pr)!!.id)
                }
            }
            return map
        }
        @JvmStatic fun backupSettingAllowed(k: String?): Boolean {
            return ((k != null) && (BACKUP_SETTINGS)!!.contains((k)!!))
        }
        private val BACKUP_BOOL: MutableSet<String?>? = java.util.HashSet<String?>(java.util.Arrays.asList("dynamicColor", "notifSpeed", "twoColumn", "allGroupTab", "autoSort", "autoDeleteInvalid", "deleteConfirm", "firstRunGuideSeen", "iranBypass", "blockAds", "blockAdult", "blockQuic", "lanBypass", "ipv6", "preferIpv6", "sniffing", "sniffingRouteOnly", "fakeDns", "localDns", "dnsParallel", "dnsServeStale", "localProxy", "socksUdp", "hevTun", "autoReconnect", "fragmentEnabled", "speedFixV220", "exitIpAuto", "updatePrerelease", "dnsValidateRegion", "autoTestAfterUpdate", "dynamicPort"))
        private val BACKUP_INT: MutableSet<String?>? = java.util.HashSet<String?>(java.util.Arrays.asList("mtu", "observatoryInterval", "maxRetries", "healthIntervalSec", "concurrentTests", "leastLoadInterval", "leastLoadSampling", "leastLoadTimeout", "hysteriaHopInterval", "hevTcpTimeoutSec", "hevUdpTimeoutSec"))
        private val BACKUP_LONG: MutableSet<String?>? = java.util.HashSet<String?>(java.util.Arrays.asList("updateIntervalHours"))
        /** Typed backup value must match the key's real type. */
        @JvmStatic fun backupSettingTypeMatches(k: String?, type: Char): Boolean {
            if (!(backupSettingAllowed(k))) {
                return false
            }
            if ((BACKUP_BOOL)!!.contains((k)!!)) {
                return (type == 'b')
            }
            if ((BACKUP_INT)!!.contains((k)!!)) {
                return (type == 'i')
            }
            if ((BACKUP_LONG)!!.contains((k)!!)) {
                return ((type == 'l') || (type == 'i'))
            }
            return (type == 's')
        }
        @JvmStatic fun filterBackupSettings(`in`: MutableMap<String?, String?>?): MutableMap<String?, String?>? {
            var `out`: MutableMap<String?, String?>? = LinkedHashMap<String?, String?>()
            if ((`in` != null)) {
                __loop7@ for (e in ((`in`)!!.entries)!!) {
                    var v: String? = (e)!!.value
                    // Typed values must match the key type; untyped
                    // legacy/internal values pass here and are
                    // rejected only on backup import (v2.75).
                    var typed: Boolean = ((((v != null) && ((v)!!.length >= 2)) && ((v)!![1] == ':')) && (("blifs".indexOf(((v)!![0])!!)).toInt() >= 0))
                    if (((backupSettingAllowed((e)!!.key) && (v != null)) && ((!(typed) || backupSettingTypeMatches((e)!!.key, (v)!![0]))))) {
                        (`out`)!!.put((e)!!.key, v)
                    }
                }
            }
            return `out`
        }
        @JvmStatic fun encode(d: StoreData.Data?): String? {
            var d = d
            if ((d == null)) {
                d = StoreData.Data()
            }
            var root: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (root)!!.put("version", 2L)
            (root)!!.put("generation", maxOf(0L, (d)!!.generation))
            (root)!!.put("savedAtMs", maxOf(0L, (d)!!.savedAtMs))
            var profs: MutableList<Any?>? = ArrayList<Any?>()
            if (((d)!!.profiles != null)) {
                // Encode cap = decode cap (audit v2.74): saving
                // 2001 profiles "succeeded" then lost one on restart.
                __loop8@ for (p in ((d)!!.profiles)!!) {
                    if (((p == null) || ((profs)!!.size >= MAX_PROFILES))) {
                        continue@__loop8
                    }
                    (profs)!!.add(profileToMap(p))
                }
            }
            (root)!!.put("profiles", profs)
            var subs: MutableList<Any?>? = ArrayList<Any?>()
            __loop9@ for (s in ((d)!!.subscriptions
                    ?: ArrayList<Subscription?>())) {
                if (((s != null) && ((subs)!!.size < MAX_SUBSCRIPTIONS))) {
                    (subs)!!.add(subToMap(s))
                }
            }
            (root)!!.put("subscriptions", subs)
            var rules: MutableList<Any?>? = ArrayList<Any?>()
            __loop10@ for (r in ((d)!!.rules
                    ?: ArrayList<Routing.Rule?>())) {
                if (((r != null) && ((rules)!!.size < MAX_RULES))) {
                    (rules)!!.add((r)!!.toMap())
                }
            }
            (root)!!.put("rules", rules)
            (root)!!.put("perApp", (((if (((d)!!.perApp == null)) Routing.PerApp() else (d)!!.perApp)))!!.toMap())
            (root)!!.put("selectedId", (if (((d)!!.selectedId == null)) "" else (d)!!.selectedId))
            var free: MutableList<Any?>? = ArrayList<Any?>()
            if (((d)!!.freeProfiles != null)) {
                __loop11@ for (p in ((d)!!.freeProfiles)!!) {
                    if (((p != null) && ((free)!!.size < MAX_FREE))) {
                        (free)!!.add(profileToMap(p))
                    }
                }
            }
            (root)!!.put("freeProfiles", free)
            (root)!!.put("freeUpdatedAt", Math.max(0L, (d)!!.freeUpdatedAt))
            (root)!!.put("freeLastError", (if (((d)!!.freeLastError == null)) "" else (d)!!.freeLastError))
            var settings: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (settings)!!.putAll((filterBackupSettings((d)!!.settings))!!)
            (root)!!.put("settings", settings)
            return MiniJson.stringify(root)
        }
        /** True when the blob declares a schema newer than this build.
             *  Such a blob must be preserved, never overwritten by a save. */
        @JvmStatic fun isFutureVersion(json: String?): Boolean {
            if (((json == null) || ((json)!!.trim { it <= ' ' })!!.isEmpty())) {
                return false
            }
            try {
                return (MiniJson.lng(MiniJson.parseObject(json), "version", (2).toLong()) > (2).toLong())
            } catch (e: Exception) {
                return false
            }
        }
        /** True when the blob is present but not a usable v2 store blob:
             *  unparseable, oversize, or parseable-but-wrong-shape (audit
             *  v2.23: wrong-shape decoded to empty and the next save then
             *  overwrote it with no corrupt copy preserved). */
        @JvmStatic fun isCorrupt(json: String?): Boolean {
            if (((json == null) || ((json)!!.trim { it <= ' ' })!!.isEmpty())) {
                return false
            }
            if (((json)!!.length > MAX_BLOB_CHARS)) {
                return true
            }
            var root: MutableMap<String?, Any?>? = null
            try {
                root = MiniJson.parseObject(json)
            } catch (e: Exception) {
                return true
            }
            if (!(((root)!!.`get`("profiles") is MutableList<*>))) {
                return true
            }
            __loop12@ for (k in arrayOf("subscriptions", "rules", "freeProfiles")) {
                var v: Any? = (root)!!.`get`(k)
                if (((v != null) && !((v is MutableList<*>)))) {
                    return true
                }
            }
            // Wrong-shape perApp/settings silently decoded to off/empty
            // and the next save overwrote the user's choice (v2.26).
            var pa: Any? = (root)!!.`get`("perApp")
            if (((pa != null) && !((pa is MutableMap<*, *>)))) {
                return true
            }
            if ((pa is MutableMap<*, *>)) {
                var pkgs: Any? = (((pa) as MutableMap<*, *>?))!!.`get`("packages")
                if (((pkgs != null) && !((pkgs is MutableList<*>)))) {
                    return true
                }
            }
            var st: Any? = (root)!!.`get`("settings")
            if (((st != null) && !((st is MutableMap<*, *>)))) {
                return true
            }
            __loop13@ for (k in arrayOf("profiles", "subscriptions", "rules", "freeProfiles")) {
                var v: Any? = (root)!!.`get`(k)
                if ((v is MutableList<*>)) {
                    __loop14@ for (o in (((v) as MutableList<Any?>?))!!) {
                        if (!((o is MutableMap<*, *>))) {
                            return true
                        }
                    }
                }
            }
            return false
        }
        @JvmStatic fun decode(json: String?): StoreData.Data? {
            var d: StoreData.Data? = StoreData.Data()
            if (((json == null) || ((json)!!.trim { it <= ' ' })!!.isEmpty())) {
                return d
            }
            if (((json)!!.length > MAX_BLOB_CHARS)) {
                (d)!!.droppedRecords++
                return d
            }
            var root: MutableMap<String?, Any?>? = null
            try {
                root = MiniJson.parseObject(json)
            } catch (e: Exception) {
                (d)!!.droppedRecords++
                return d
            }
            var ver: Long = MiniJson.lng(root, "version", (2).toLong())
            if ((ver > (2).toLong())) {
                (d)!!.futureVersion = true
                return d
            }
            // Clamp stamps (reaudit 66): a corrupt/huge
            // generation overflowed nextGeneration negative,
            // and a far-future savedAtMs won every recovery
            // tie forever. Same future bound as freeUpdatedAt.
            (d)!!.generation = minOf(1000000000000L, maxOf(0L,
                MiniJson.lng(root, "generation", 0L)))
            val savedAtRaw = MiniJson.lng(root, "savedAtMs", 0L)
            (d)!!.savedAtMs = if (savedAtRaw < 0L
                    || savedAtRaw > System.currentTimeMillis()
                        + 86400000L) 0L else savedAtRaw
            var profs: Any? = (root)!!.`get`("profiles")
            (d)!!.hasProfiles = (profs is MutableList<*>)
            if ((profs is MutableList<*>)) {
                __loop15@ for (o in (((profs) as MutableList<Any?>?))!!) {
                    if (!((o is MutableMap<*, *>))) {
                        (d)!!.droppedRecords++
                        continue@__loop15
                    }
                    if ((o is MutableMap<*, *>)) {
                        if ((((d)!!.profiles)!!.size >= MAX_PROFILES)) {
                            (d)!!.droppedRecords++
                            continue@__loop15
                        }
                        var droppedParams: IntArray? = intArrayOf(0)
                        var p: Profile? = profileFromMap(((o) as MutableMap<String?, Any?>?), droppedParams)
                        (d)!!.droppedRecords = ((d)!!.droppedRecords + (droppedParams)!![0])
                        if ((p == null)) {
                            (d)!!.droppedRecords++
                            continue@__loop15
                        }
                        if (Profile.isRemovedProtocol((p)!!.protocol)) {
                            (d)!!.removedProfiles++
                        }
                        var dup: Boolean = false
                        __loop16@ for (e in ((d)!!.profiles)!!) {
                            if (((e)!!.id)!!.equals((p)!!.id)) {
                                dup = true
                            }
                        }
                        if (dup) {
                            (d)!!.droppedRecords++
                            continue@__loop15
                        }
                        ((d)!!.profiles)!!.add(p)
                    }
                }
            }
            (d)!!.selectedId = MiniJson.str(root, "selectedId", "")
            var subs: Any? = (root)!!.`get`("subscriptions")
            (d)!!.hasSubscriptions = (subs is MutableList<*>)
            if ((subs is MutableList<*>)) {
                __loop17@ for (o in (((subs) as MutableList<Any?>?))!!) {
                    if (!((o is MutableMap<*, *>))) {
                        (d)!!.droppedRecords++
                        continue@__loop17
                    }
                    if ((((d)!!.subscriptions)!!.size >= MAX_SUBSCRIPTIONS)) {
                        (d)!!.droppedRecords++
                        continue@__loop17
                    }
                    var droppedHeaders: IntArray? = intArrayOf(0)
                    var s: Subscription? = subFromMap(((o) as MutableMap<String?, Any?>?), droppedHeaders)
                    (d)!!.droppedRecords = ((d)!!.droppedRecords + (droppedHeaders)!![0])
                    var dup: Boolean = false
                    __loop18@ for (e in ((d)!!.subscriptions)!!) {
                        if (((e)!!.id)!!.equals((s)!!.id)) {
                            dup = true
                        }
                    }
                    if (dup) {
                        (d)!!.droppedRecords++
                        continue@__loop17
                    }
                    ((d)!!.subscriptions)!!.add(s)
                }
            }
            var rules: Any? = (root)!!.`get`("rules")
            (d)!!.hasRules = (rules is MutableList<*>)
            if ((rules is MutableList<*>)) {
                __loop19@ for (o in (((rules) as MutableList<Any?>?))!!) {
                    if (!((o is MutableMap<*, *>))) {
                        (d)!!.droppedRecords++
                        continue@__loop19
                    }
                    if ((((d)!!.rules)!!.size >= MAX_RULES)) {
                        (d)!!.droppedRecords++
                        continue@__loop19
                    }
                    var r: Routing.Rule? = Routing.Rule.fromMap(((o) as MutableMap<String?, Any?>?))
                    (d)!!.droppedRecords = ((d)!!.droppedRecords + (r)!!.dropped)
                    var dup: Boolean = false
                    __loop20@ for (e in ((d)!!.rules)!!) {
                        if (((e)!!.id)!!.equals((r)!!.id)) {
                            dup = true
                        }
                    }
                    if (dup) {
                        (d)!!.droppedRecords++
                        continue@__loop19
                    }
                    ((d)!!.rules)!!.add(r)
                }
            }
            var free: Any? = (root)!!.`get`("freeProfiles")
            (d)!!.hasFree = (free is MutableList<*>)
            if ((free is MutableList<*>)) {
                __loop21@ for (o in (((free) as MutableList<Any?>?))!!) {
                    if (!((o is MutableMap<*, *>))) {
                        (d)!!.droppedRecords++
                        continue@__loop21
                    }
                    if ((o is MutableMap<*, *>)) {
                        if ((((d)!!.freeProfiles)!!.size >= MAX_FREE)) {
                            (d)!!.droppedRecords++
                            continue@__loop21
                        }
                        var droppedParams: IntArray? = intArrayOf(0)
                        var p: Profile? = profileFromMap(((o) as MutableMap<String?, Any?>?), droppedParams)
                        (d)!!.droppedRecords = ((d)!!.droppedRecords + (droppedParams)!![0])
                        if ((p == null)) {
                            (d)!!.droppedRecords++
                            continue@__loop21
                        }
                        if (Profile.isRemovedProtocol((p)!!.protocol)) {
                            (d)!!.removedProfiles++
                        }
                        var dup: Boolean = false
                        __loop22@ for (e in ((d)!!.freeProfiles)!!) {
                            if (((e)!!.id)!!.equals((p)!!.id)) {
                                dup = true
                            }
                        }
                        if (dup) {
                            (d)!!.droppedRecords++
                            continue@__loop21
                        }
                        ((d)!!.freeProfiles)!!.add(p)
                    }
                }
            }
            var freeAt: Long = MiniJson.lng(root, "freeUpdatedAt", (0).toLong())
            // A future/negative timestamp from an old/corrupt blob must
            // not suppress (or force) refresh forever.
            (d)!!.freeUpdatedAt = ((if (((freeAt < (0).toLong()) || (freeAt > (System.currentTimeMillis() + 86400000L)))) (0).toLong() else freeAt)).toLong()
            (d)!!.freeLastError = MiniJson.str(root, "freeLastError", "")
            if ((((d)!!.freeLastError)!!.length > 512)) {
                (d)!!.freeLastError = ((d)!!.freeLastError)!!.substring(0, 512)
            }
            var settingsObj: Any? = (root)!!.`get`("settings")
            if ((settingsObj is MutableMap<*, *>)) {
                __loop23@ for (e in ((((settingsObj) as MutableMap<*, *>?))!!.entries)!!) {
                    if ((((d)!!.settings)!!.size >= 300)) {
                        (d)!!.droppedRecords++
                        continue@__loop23
                    }
                    var k: String? = java.lang.String.valueOf((e)!!.key)
                    if (((e)!!.value == null)) {
                        (d)!!.droppedRecords++
                        continue@__loop23
                    }
                    var v: String? = java.lang.String.valueOf((e)!!.value)
                    // favoriteIds is a comma list of 25-char ids: the
                    // generic 4096 cap silently dropped >~157 favorites
                    // on backup import (audit v2.40). Allow the list
                    // its own bound and count anything still dropped.
                    var cap: Int = (if ("favoriteIds".equals(k)) 65536 else 4096)
                    // Internal blob may hold untyped values; typed
                    // type-matching is enforced on backup import
                    // (filterBackupSettings/settingsValid, v2.75).
                    if ((backupSettingAllowed(k) && ((v)!!.length <= cap))) {
                        ((d)!!.settings)!!.put(k, v)
                    } else if (backupSettingAllowed(k)) {
                        (d)!!.droppedRecords++
                    }
                }
            }
            // v2.37 identity migration: stored selected/favorite ids
            // may use the pre-length-prefix formula; map them onto the
            // recomputed ids so selection/favorites survive the update.
            run {
                // Ambiguous legacy ids (delimiter collision, audit
                // v2.38) must not remap selection to the wrong server;
                // main profiles win over free-cache duplicates.
                var legacyToNew: MutableMap<String?, String?>? = unambiguousLegacyMap((d)!!.profiles, (d)!!.freeProfiles)
                // vc32700 standalone-Psiphon migration: remap
                // selected/favorite/chain/exit references from the
                // pre-migration id to the Aether profile id.
                __loopMig@ for (list in (java.util.Arrays.asList((d)!!.profiles, (d)!!.freeProfiles))!!) {
                    for (mp in (list)!!) {
                        if ((mp != null) && !(((mp)!!.migratedFromId ?: "").isEmpty())
                            && !((legacyToNew)!!.containsKey((mp)!!.migratedFromId))) {
                            (legacyToNew)!!.put((mp)!!.migratedFromId, (mp)!!.id)
                        }
                    }
                }
                for (refKey in arrayOf("chainProfileId", "wasConnectedProfileId")) {
                    var refVal: String? = ((d)!!.settings)!!.`get`(refKey)
                    if ((refVal != null) && (refVal)!!.startsWith("s:")) {
                        var refId: String? = (refVal)!!.substring(2)
                        if ((legacyToNew)!!.containsKey(refId)) {
                            ((d)!!.settings)!!.put(refKey, "s:" + (legacyToNew)!!.`get`(refId))
                        }
                    }
                }
                for (sub in ((d)!!.subscriptions)!!) {
                    if ((sub != null) && (legacyToNew)!!.containsKey((sub)!!.exitProxyId)) {
                        (sub)!!.exitProxyId = (legacyToNew)!!.`get`((sub)!!.exitProxyId)
                    }
                }
                var ambiguous: MutableSet<String?>? = legacyAmbiguousIds((d)!!.profiles, (d)!!.freeProfiles)
                if ((legacyToNew)!!.containsKey((d)!!.selectedId)) {
                    (d)!!.selectedId = (legacyToNew)!!.`get`((d)!!.selectedId)
                } else if ((ambiguous)!!.contains(((d)!!.selectedId)!!)) {
                    (d)!!.selectedId = ""
                }
                // never keep a dead/wrong id
                var fav: String? = ((d)!!.settings)!!.`get`("favoriteIds")
                if (((fav != null) && (fav)!!.startsWith("s:"))) {
                    var nb: StringBuilder? = StringBuilder("s:")
                    var first: Boolean = true
                    __loop24@ for (id in (java.util.regex.Pattern.compile(",").split(((fav)!!.substring(2))!!))!!) {
                        if ((id)!!.isEmpty()) {
                            continue@__loop24
                        }
                        if (!(first)) {
                            (nb)!!.append(',')
                        }
                        first = false
                        if ((ambiguous)!!.contains((id)!!)) {
                            // Drop ambiguous favorite instead of
                            // keeping a dead legacy id (v2.53).
                            if ((((nb)!!.length > 2) && ((nb)!![((nb)!!.length - 1)] == ','))) {
                                (nb)!!.setLength(((nb)!!.length - 1))
                            }
                            first = ((nb)!!.length <= 2)
                            continue@__loop24
                        }
                        (nb)!!.append((legacyToNew)!!.getOrDefault(id, id))
                    }
                    ((d)!!.settings)!!.put("favoriteIds", (nb)!!.toString())
                }
            }
            // Split-range direct union from backup (audit v2.38).
            (d)!!.droppedRecords = ((d)!!.droppedRecords + Routing.disableCatchAllUnion((d)!!.rules))
            var perApp: Any? = (root)!!.`get`("perApp")
            (d)!!.hasPerApp = (perApp is MutableMap<*, *>)
            if (((perApp != null) && !((perApp is MutableMap<*, *>)))) {
                (d)!!.droppedRecords++
            }
            if ((perApp is MutableMap<*, *>)) {
                (d)!!.perApp = Routing.PerApp.fromMap(((perApp) as MutableMap<String?, Any?>?))
                (d)!!.droppedRecords = ((d)!!.droppedRecords + ((d)!!.perApp)!!.dropped)
            }
            return d
        }
        /** Single-profile JSON export (share as JSON; re-importable). */
        /** Backup import must not silently enable insecure http
             *  fetch or inject credential headers (v2.79); the user
             *  re-enables per subscription in the editor. */
        @JvmStatic fun sanitizeBackupImport(d: StoreData.Data?) {
            if ((d == null)) {
                return
            }
            __loop25@ for (s in ((d)!!.subscriptions)!!) {
                if ((s == null)) {
                    continue@__loop25
                }
                if ((s)!!.allowInsecureHttp) {
                    (d)!!.backupInsecureReset++
                }
                (s)!!.allowInsecureHttp = false
                (d)!!.backupHeadersDropped = ((d)!!.backupHeadersDropped + ((s)!!.customHeaders)!!.size)
                ((s)!!.customHeaders)!!.clear()
            }
            // Restoring is an import, not a UI choice (v2.85): do
            // not rely solely on Backup.decrypt's payload strip —
            // a marker that reaches decode by any other encoding
            // must not resurrect DNS-outside / allow-insecure /
            // scan-fresh consent on main or free profiles.
            __loop26@ for (list in (java.util.Arrays.asList((d)!!.profiles, (d)!!.freeProfiles))!!) {
                if ((list == null)) {
                    continue@__loop26
                }
                __loop27@ for (p in (list)!!) {
                    if ((p == null)) {
                        continue@__loop27
                    }
                    var stripped: Boolean = (p)!!.stripUserDnsOutside()
                    stripped = (stripped or (p)!!.stripUserAllowInsecure())
                    stripped = (stripped or (p)!!.stripScanFresh())
                    var scrubbed: String? = scrubScanFreshFromLink(Profile.scrubUserAllowFromLink((p)!!.rawLink))
                    if (!((scrubbed)!!.equals((p)!!.rawLink))) {
                        (p)!!.rawLink = scrubbed
                        stripped = true
                    }
                    if (stripped) {
                        (p)!!.refreshId()
                    }
                }
            }
        }
        @JvmStatic fun sanitizeRawConfig306(raw: String?): String? {
            return try {
                var cfg: MutableMap<String?, Any?>? =
                    MiniJson.parseObject(raw) ?: return null
                XrayConfig.stripVerifyCertificates(cfg)
                for (k in arrayOf("api", "metrics", "reverse", "log",
                        "observatory", "burstObservatory")) {
                    XrayConfig.ciRemove(cfg, k)
                }
                stripConsentNode306(cfg)
                MiniJson.stringify(cfg)
            } catch (e: Exception) { null }
        }
        private @JvmStatic fun stripConsentNode306(node: Any?) {
            if (node is MutableMap<*, *>) {
                var m: MutableMap<String?, Any?>? =
                    ((node) as MutableMap<String?, Any?>?)
                var it: MutableIterator<MutableMap.MutableEntry<String?, Any?>?>? =
                    ((m)!!.entries)!!.iterator()
                while ((it)!!.hasNext()) {
                    var e: MutableMap.MutableEntry<String?, Any?>? =
                        (it)!!.next()
                    if (Profile.isUserAllowInsecureKey((e)!!.key)
                        || Profile.isUserDnsOutsideKey((e)!!.key)
                        || Profile.isScanFreshKey((e)!!.key)
                        || "allowInsecure".equals((e)!!.key, true)
                        || "insecure".equals((e)!!.key, true)
                        || "skipCertVerify".equals((e)!!.key, true)) {
                        (it)!!.remove()
                    } else stripConsentNode306((e)!!.value)
                }
            } else if (node is MutableList<*>) {
                for (v in (((node) as MutableList<Any?>?))!!) {
                    stripConsentNode306(v)
                }
            }
        }
        @JvmStatic fun profileJson(p: Profile?): String? {
            var m: MutableMap<String?, Any?>? = profileToMap(p)
            // Shared export is an import for the receiver: the
            // explicit-UI-choice DNS marker must not travel
            // (audit v2.74, same rule as backup).
            // Shared single-profile export must not leak the
            // subscription URL/id or local ping state (audit v2.75).
            (m)!!.remove("sub")
            (m)!!.remove("subId")
            (m)!!.remove("manual")
            (m)!!.remove("ping")
            (m)!!.remove("tcpPing")
            (m)!!.remove("lastPingKind")
            var params: Any? = (m)!!.`get`("params")
            if ((params is MutableMap<*, *>)) {
                var pm: MutableMap<String?, Any?>? = ((params) as MutableMap<String?, Any?>?)
                // Chain hop must not travel in a shared export
                // either (v2.85): toLink already withholds the
                // detour credential and marks detour_broken, but
                // the params map leaked detour_* verbatim, so the
                // receiver silently regained the hop. Fail closed
                // the same way; scan_fresh consent likewise.
                var chain: Any? = (pm)!!.`get`("detour_protocol")
                var broken: Any? = (pm)!!.`get`("detour_broken")
                var hadChain: Boolean = (((chain is String) && !((((chain) as String?))!!.isEmpty())) || ((broken is String) && !((((broken) as String?))!!.isEmpty())))
                ((pm)!!.keys)!!.removeIf({ k -> (((((Profile.isUserDnsOutsideKey(k) || Profile.isUserAllowInsecureKey(k)) || Profile.isScanFreshKey(k)) || (k)!!.startsWith("clash_")) || ((k)!!.startsWith("detour_") && !("detour_broken".equals(k)))) || "inner_hop_seen".equals(k, true) || "chainMemberIds".equals(k, true) || "chainMembersMissing".equals(k, true)) })
                if (hadChain) {
                    (pm)!!.put("detour_broken", "1")
                }
                // rawConfig must not export embedded private
                // keys/consent (audit P1): sanitize or drop it.
                // Case-variant rawConfig keys are dropped too
                // (QA vc30600).
                for (k in ArrayList((pm)!!.keys)) {
                    if (k != null && "rawConfig".equals(k, true)
                            && !"rawConfig".equals(k)) (pm)!!.remove(k)
                }
                // Custom/ECH outbound JSON: same consent
                // scrub as rawConfig; invalid JSON is dropped
                // and marked missing (fail closed), never
                // exported verbatim with embedded consent.
                for (obKey in listOf("customOutbound",
                        "echOutbound")) {
                    var obVal: Any? = (pm)!!.`get`(obKey)
                    if (obVal != null && !(obVal is String
                            && obVal.isEmpty())) {
                        var cleanOb: String? = if (obVal is String)
                            sanitizeRawConfig306(obVal) else null
                        var validOb: Boolean = false
                        if (cleanOb != null) {
                            try {
                                Profile.validatedOutboundJson(cleanOb)
                                validOb = true
                            } catch (e: Exception) { }
                        }
                        if (validOb) {
                            (pm)!!.put(obKey, cleanOb)
                        } else {
                            (pm)!!.remove(obKey)
                            (pm)!!.put(obKey + "Missing", "1")
                        }
                    }
                }
                var rawCfg: Any? = (pm)!!.`get`("rawConfig")
                if (rawCfg != null && !(rawCfg is String && rawCfg.isEmpty())) {
                    var clean: String? = if (rawCfg is String)
                        sanitizeRawConfig306(rawCfg) else null
                    if (clean == null) (pm)!!.remove("rawConfig")
                    else (pm)!!.put("rawConfig", clean)
                }
            }
            // Fresh link from current fields (v2.79), never stale raw.
            // toLink's synthesize path still emits scan_fresh=1
            // (v2.85): scrub it here so the shared link cannot
            // carry the transient scan consent either.
            (m)!!.put("link", scrubScanFreshFromLink(Profile.scrubUserAllowFromLink((p)!!.toLink())))
            return MiniJson.stringify(m)
        }
        /** Remove scan_fresh/scan-fresh query params (percent-
             *  encoded spellings included) from a link string. */
        internal @JvmStatic fun scrubScanFreshFromLink(link: String?): String? {
            if ((link == null)) {
                return ""
            }
            var q: Int = (link)!!.indexOf('?')
            if ((q < 0)) {
                return link
            }
            var hash: Int = (link)!!.indexOf('#', q)
            var query: String? = (if ((hash >= 0)) (link)!!.substring((q + 1), hash) else (link)!!.substring((q + 1)))
            var kept: StringBuilder? = StringBuilder()
            var changed: Boolean = false
            __loop28@ for (pair in (java.util.regex.Pattern.compile("&").split((query)!!))!!) {
                if ((pair)!!.isEmpty()) {
                    continue@__loop28
                }
                var eq: Int = (pair)!!.indexOf('=')
                var k: String? = Profile.pctDecode((if ((eq < 0)) pair else (pair)!!.substring(0, eq)))
                if (Profile.isScanFreshKey(k)) {
                    changed = true
                    continue@__loop28
                }
                if (((kept)!!.length > 0)) {
                    (kept)!!.append('&')
                }
                (kept)!!.append(pair)
            }
            if (!(changed)) {
                return link
            }
            var `out`: StringBuilder? = StringBuilder((link)!!.substring(0, q))
            if (((kept)!!.length > 0)) {
                ((`out`)!!.append('?'))!!.append(kept)
            }
            if ((hash >= 0)) {
                (`out`)!!.append((link)!!.substring(hash))
            }
            return (`out`)!!.toString()
        }
        internal @JvmStatic fun profileToMap(p: Profile?): MutableMap<String?, Any?>? {
            var m: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (m)!!.put("link", scrubScanFreshFromLink(Profile.scrubUserAllowFromLink((p)!!.rawLink)))
            (m)!!.put("name", (p)!!.name)
            (m)!!.put("sub", (p)!!.subscription)
            (m)!!.put("subId", (p)!!.subscriptionId)
            (m)!!.put("manual", (p)!!.manual)
            (m)!!.put("ping", clampPing((p)!!.pingMs))
            (m)!!.put("tcpPing", clampPing((p)!!.tcpPingMs))
            (m)!!.put("lastPingKind", (p)!!.lastPingKind)
            // Full fields too: JSON-imported profiles have no rawLink and
            // must survive restart/backup (data-loss audit fix).
            (m)!!.put("protocol", (p)!!.protocol)
            (m)!!.put("address", (p)!!.address)
            (m)!!.put("port", ((p)!!.port).toLong())
            (m)!!.put("credential", (p)!!.credential)
            var params: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            __loop29@ for (e in (((p)!!.params)!!.entries)!!) {
                // Transient user consent is never persisted or shared
                // (allow-insecure, dns-outside, scan-fresh: F10).
                if ((Profile.isUserAllowInsecureKey((e)!!.key)
                        || Profile.isUserDnsOutsideKey((e)!!.key)
                        || Profile.isScanFreshKey((e)!!.key))) {
                    continue@__loop29
                }
                (params)!!.put((e)!!.key, (e)!!.value)
            }
            (m)!!.put("params", params)
            return m
        }
        /** True when a stored record is a protocol removed in
         *  vc32700 (retained fail-closed, not corruption). */
        internal @JvmStatic fun isRemovedProfileMap(m: MutableMap<String?, Any?>?): Boolean {
            if (m == null) return false
            var proto: String = ((MiniJson.str(m, "protocol", ""))!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
            if (Profile.isRemovedProtocol(proto)) return true
            return (proto)!!.isEmpty() && Profile.isRemovedLink(MiniJson.str(m, "link", ""))
        }
        internal @JvmStatic fun profileFromMap(m: MutableMap<String?, Any?>?): Profile? {
            return profileFromMap(m, IntArray(1))
        }
        internal @JvmStatic fun profileFromMap(m: MutableMap<String?, Any?>?, dropped: IntArray?): Profile? {
            var dropped = dropped
            // v303-13: length caps on decode fields
            var link: String? = MiniJson.str(m, "link", "")
            if (((link)!!.length > 65536)) { (dropped)!![0]++; return null }
            // Edited full fields are authoritative; rawLink is only a
            // fallback for legacy records without full fields.
            var proto0: String = ((MiniJson.str(m, "protocol", ""))!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
            // vc32700: removed protocols are retained fail-closed
            // (never auto-deleted); standalone Psiphon migrates
            // to Aether Psiphon-only below.
            var migratePsi: Boolean = "psiphon".equals(proto0)
                || ((proto0)!!.isEmpty() && ((link ?: "").trim { it <= ' ' }.lowercase(java.util.Locale.ROOT)).startsWith("psiphon://"))
            var addrless0: Boolean = ("custom".equals(proto0) || "aether".equals(proto0) || "policygroup".equals(proto0) || "customoutbound".equals(proto0) || "proxychain".equals(proto0) || migratePsi)
            var port0: Long = MiniJson.lng(m, "port", (0).toLong())
            // Full fields are authoritative only when they carry a
            // usable endpoint (audit v2.73): protocol+params with
            // empty address/port 0 discarded a valid stored link.
            var hasFull: Boolean = ((!((proto0)!!.isEmpty()) && ((m)!!.`get`("params") is MutableMap<*, *>)) && ((addrless0 || ((!(((MiniJson.str(m, "address", ""))!!.trim { it <= ' ' })!!.isEmpty()) && (port0 > (0).toLong())) && (port0 <= (65535).toLong())))))
            var parsed: MutableList<Profile?>? = (if (hasFull) java.util.Collections.emptyList() else Profile.parseImport(link))
            var p: Profile? = null
            if (!((parsed)!!.isEmpty())) {
                p = (parsed)!!.`get`(0)
            } else {
                var proto: String? = MiniJson.str(m, "protocol", "")
                if ((proto)!!.isEmpty()) {
                    // Legacy link-only removed-type record: retain
                    // fail-closed from its scheme, never auto-delete.
                    if (migratePsi) {
                        proto = "psiphon"
                    } else if (Profile.isRemovedLink(link)) {
                        var scheme: String = ((link)!!.trim { it <= ' ' }.substringBefore("://")).lowercase(java.util.Locale.ROOT)
                        proto = (if ((scheme)!!.startsWith("naive")) "naive" else scheme)
                    } else {
                        return null
                    }
                }
                p = Profile()
                (p)!!.protocol = ((proto)!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
                (p)!!.address = (MiniJson.str(m, "address", ""))!!.trim { it <= ' ' }
                var port: Long = MiniJson.lng(m, "port", (0).toLong())
                (p)!!.port = (if (((port < (0).toLong()) || (port > (65535).toLong()))) 0 else (port).toInt())
                // A stored record with no usable endpoint (custom full
                // configs excepted) is dropped+counted, not shown as a
                // connectable station that can only fail.
                // Aether/Psiphon legitimately have no address; dropping
                // them on decode deleted the profile after restart
                // (audit v2.30).
                var addrless: Boolean = ("custom".equals((p)!!.protocol) || "aether".equals((p)!!.protocol) || "policygroup".equals((p)!!.protocol) || "customoutbound".equals((p)!!.protocol) || "proxychain".equals((p)!!.protocol) || migratePsi || Profile.isRemovedProtocol((p)!!.protocol))
                if ((!(addrless) && ((((p)!!.address)!!.isEmpty() || ((p)!!.port == 0))))) {
                    return null
                }
                var credObj: Any? = (m)!!.`get`("credential")
                if (((credObj != null) && !((credObj is String)))) {
                    (dropped)!![0]++
                }
                (p)!!.credential = (if ((credObj is String)) ((credObj) as String?) else "")
                var params: Any? = (m)!!.`get`("params")
                if (((params != null) && !((params is MutableMap<*, *>)))) {
                    (dropped)!![0]++
                }
                if ((params is MutableMap<*, *>)) {
                    __loop30@ for (e in ((((params) as MutableMap<*, *>?))!!.entries)!!) {
                        if ((((((((e)!!.key is String) && ((e)!!.value is String)) && (((p)!!.params)!!.size < 128)) && !(Profile.isUserAllowInsecureKey((((e)!!.key) as String?))) && !(Profile.isUserDnsOutsideKey((((e)!!.key) as String?))) && !(Profile.isScanFreshKey((((e)!!.key) as String?)))) && (((((e)!!.key) as String?))!!.length <= 128)) && (((((e)!!.value) as String?))!!.length <= ((if ("rawConfig".equals((e)!!.key)) 1048576 else 65536))))) {
                            ((p)!!.params)!!.put((((e)!!.key) as String?), (((e)!!.value) as String?))
                        } else if ((!(((e)!!.key is String)) || (!(Profile.isUserAllowInsecureKey((((e)!!.key) as String?))) && !(Profile.isUserDnsOutsideKey((((e)!!.key) as String?))) && !(Profile.isScanFreshKey((((e)!!.key) as String?)))))) {
                            (dropped)!![0]++
                        }
                    }
                }
                if (Profile.isRemovedProtocol((p)!!.protocol) && ((p)!!.address)!!.isEmpty() && Profile.isRemovedLink(link)) {
                    try {
                        var uri: java.net.URI? = java.net.URI((link)!!.trim { it <= ' ' })
                        if (((uri)!!.host) != null) (p)!!.address = (uri)!!.host
                        if ((uri)!!.port > 0) (p)!!.port = (uri)!!.port
                        if (((p)!!.credential)!!.isEmpty() && ((uri)!!.userInfo) != null) (p)!!.credential = (uri)!!.userInfo
                    } catch (ignored: Exception) {
                    }
                }
                if (migratePsi) {
                    // Link-only legacy record: recover params from
                    // the old link by parsing it as an Aether link.
                    if (((p)!!.params)!!.isEmpty() && ((link ?: "").trim { it <= ' ' }.lowercase(java.util.Locale.ROOT)).startsWith("psiphon://")) {
                        var conv: Profile? = Profile.parse("aether://" + (link)!!.trim { it <= ' ' }.substring("psiphon://".length))
                        if (conv != null) {
                            for (e in (((conv)!!.params)!!.entries)!!) {
                                if (!(((p)!!.params)!!.containsKey((e)!!.key))) {
                                    ((p)!!.params)!!.put((e)!!.key, (e)!!.value)
                                }
                            }
                            if (((p)!!.credential)!!.isEmpty()) (p)!!.credential = (conv)!!.credential
                            if (((p)!!.address)!!.isEmpty()) (p)!!.address = (conv)!!.address
                            if ((p)!!.port == 0) (p)!!.port = (conv)!!.port
                        }
                    }
                    (p)!!.protocol = "psiphon"
                    (p)!!.refreshId()
                    (p)!!.migratedFromId = (p)!!.id
                    (p)!!.protocol = "aether"
                    // A legacy psiphon record meant Psiphon-only.
                    // An explicit off-family value (off/false/0/no,
                    // same set canonicalPsiphonShape maps to "off")
                    // must not silently downgrade it to plain
                    // Aether; normalize it to "only" like the
                    // missing-value case. An unknown shape is left
                    // untouched so connectability stays fail-closed.
                    var psiRaw: String = ((p)!!.paramAny(
                        "psiphon", "psiphon_shape") ?: "")
                        .trim { it <= ' ' }
                        .lowercase(java.util.Locale.ROOT)
                    if (psiRaw.isEmpty() || psiRaw == "off"
                            || psiRaw == "false" || psiRaw == "0"
                            || psiRaw == "no") {
                        ((p)!!.params)!!.remove("psiphon")
                        ((p)!!.params)!!.remove("psiphon_shape")
                        ((p)!!.params)!!.put("psiphon", "only")
                    }
                    (p)!!.rawLink = ""
                    (p)!!.rawLink = (p)!!.toLink()
                    (p)!!.refreshId()
                }
                // truncated param: never silent
                // Preserve the stored share link: toLink() only
                // synthesizes aether, so overwriting here
                // destroyed share/QR/copy after restart (v2.35).
                if (!(migratePsi)) {
                    (p)!!.rawLink = (if ((link)!!.isEmpty()) scrubScanFreshFromLink((p)!!.toLink()) else scrubScanFreshFromLink(Profile.scrubUserAllowFromLink(link)))
                }
                // Root/Tor removed: stored tor_pt is preserved
                // and fails closed by name at connect time.
                // on load so no activation path or remnant stays.
                (p)!!.refreshId()
                // Stale stored link (fields edited/forged in backup)
                // must not share the old credential (audit v2.38):
                // if the link parses to a different identity than the
                // authoritative fields, regenerate from fields.
                if (!((link)!!.isEmpty())) {
                    var lp: MutableList<Profile?>? = Profile.parseImport(link)
                    if ((!((lp)!!.isEmpty()) && !((((lp)!!.`get`(0))!!.id)!!.equals((p)!!.id)))) {
                        var gen: String? = ""
                        var savedRaw: String? = (p)!!.rawLink
                        (p)!!.rawLink = ""
                        try {
                            gen = (p)!!.toLink()
                        } catch (ignored: Exception) {
                        }
                        if ((gen)!!.isEmpty()) {
                            (p)!!.rawLink = savedRaw
                        }
                        if (!((gen)!!.isEmpty())) {
                            (p)!!.rawLink = gen
                        }
                    }
                }
            }
            var name: String? = Profile.sanitizeName(MiniJson.str(m, "name", ""))
            if (!((name)!!.isEmpty())) {
                (p)!!.name = name
            }
            (p)!!.subscription = capCounted(MiniJson.str(m, "sub", ""), Subscription.MAX_URL_CHARS, dropped)
            (p)!!.subscriptionId = MiniJson.str(m, "subId", "")
            (p)!!.manual = MiniJson.bool(m, "manual", ((p)!!.subscriptionId)!!.isEmpty())
            (p)!!.pingMs = clampPing(MiniJson.lng(m, "ping", (-(2)).toLong()))
            (p)!!.tcpPingMs = clampPing(MiniJson.lng(m, "tcpPing", (-(2)).toLong()))
            var kind: String? = MiniJson.str(m, "lastPingKind", "")
            (p)!!.lastPingKind = (if (("tcp".equals(kind) || "real".equals(kind))) kind else "")
            if ((p)!!.stripUserAllowInsecure()) {
                (p)!!.refreshId()
            }
            return p
        }
        internal @JvmStatic fun capStr(v: String?, max: Int): String? {
            if ((v == null)) {
                return ""
            }
            if ((v)!!.length <= max) return v
            var end: Int = max
            // qa v3.04: never split a surrogate pair (flag emoji).
            if (end > 0 && Character.isHighSurrogate((v)!![end - 1])) end--
            return (v)!!.substring(0, end)
        }
        /** Cap with disclosure (audit v3.02): a truncated
         *  subscription field is counted in droppedRecords,
         *  never silently cut (a cut filter/override/proxy id
         *  changes behaviour with no trace). */
        internal @JvmStatic fun capCounted(v: String?, max: Int,
                                           dropped: IntArray?): String? {
            if (v != null && v.length > max && dropped != null) {
                (dropped)!![0]++
            }
            return capStr(v, max)
        }
        /** Functional-field cap: an over-long filter/override/
         *  proxy-id/user-agent is cleared and counted, never
         *  truncated into a different wrong value that then
         *  filters/dials/authenticates differently. */
        internal @JvmStatic fun clearIfOver(v: String?, max: Int,
                dropped: IntArray?): String? {
            if (v != null && v.length > max) {
                if (dropped != null) dropped[0]++
                return ""
            }
            return v ?: ""
        }
        internal @JvmStatic fun subToMap(s: Subscription?): MutableMap<String?, Any?>? {
            var m: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (m)!!.put("id", (s)!!.id)
            (m)!!.put("url", (s)!!.url)
            (m)!!.put("title", (s)!!.title)
            (m)!!.put("announce", (s)!!.announce)
            (m)!!.put("supportUrl", (s)!!.supportUrl)
            (m)!!.put("webPageUrl", (s)!!.webPageUrl)
            (m)!!.put("upload", (s)!!.uploadBytes)
            (m)!!.put("download", (s)!!.downloadBytes)
            (m)!!.put("total", (s)!!.totalBytes)
            (m)!!.put("expire", (s)!!.expireAtSec)
            (m)!!.put("intervalHours", (s)!!.updateIntervalHours)
            (m)!!.put("lastUpdatedAt", (s)!!.lastUpdatedAt)
            (m)!!.put("autoUpdate", (s)!!.autoUpdate)
            (m)!!.put("enabled", (s)!!.enabled)
            (m)!!.put("lastError", (s)!!.lastError)
            (m)!!.put("quotaPeriod", (s)!!.quotaPeriod)
            (m)!!.put("deviceLimit", ((s)!!.deviceLimit).toLong())
            // User edit fields persist (v2.43): edited name/settings
            // must survive restart and refresh.
            (m)!!.put("userTitle", (s)!!.userTitle)
            (m)!!.put("userAgent", (s)!!.userAgent)
            (m)!!.put("customHeaders", LinkedHashMap<String?, Any?>((s)!!.customHeaders))
            (m)!!.put("filterInclude", (s)!!.filterInclude)
            (m)!!.put("filterExclude", (s)!!.filterExclude)
            (m)!!.put("filterRegexInclude", (s)!!.filterRegexInclude)
            (m)!!.put("filterRegexExclude", (s)!!.filterRegexExclude)
            (m)!!.put("overrideAddress", (s)!!.overrideAddress)
            (m)!!.put("overridePort", ((s)!!.overridePort).toLong())
            (m)!!.put("userIntervalHours", (s)!!.userIntervalHours)
            (m)!!.put("allowInsecureHttp", (s)!!.allowInsecureHttp)
            (m)!!.put("fetchProxyId", (s)!!.fetchProxyId)
            (m)!!.put("exitProxyId", (s)!!.exitProxyId)
            (m)!!.put("failCount", ((s)!!.failCount).toLong())
            (m)!!.put("nextRetryAtMs", (s)!!.nextRetryAtMs)
            (m)!!.put("lastAttemptAt", (s)!!.lastAttemptAt)
            (m)!!.put("consecutiveFailures", (s)!!.consecutiveFailures.toLong())
            (m)!!.put("nextRetryAt", (s)!!.nextRetryAt)
            return m
        }
        internal @JvmStatic fun subFromMap(m: MutableMap<String?, Any?>?): Subscription? {
            return subFromMap(m, IntArray(1))
        }
        internal @JvmStatic fun subFromMap(m: MutableMap<String?, Any?>?, dropped: IntArray?): Subscription? {
            var dropped = dropped
            var s: Subscription? = Subscription()
            (s)!!.url = capCounted(MiniJson.str(m, "url", ""),
                Subscription.MAX_URL_CHARS, dropped)
            // Stable id (v2.43): an edited subscription keeps its id
            // across URL change/restart so its profiles stay owned.
            // Only the canonical s+16hex shape is trusted; decode
            // drops duplicate ids, anything else recomputes.
            var storedId: String? = MiniJson.str(m, "id", "")
            (s)!!.id = (if ((storedId)!!.matches(Regex("s[0-9a-f]{16}"))) storedId else Subscription.idForUrl((s)!!.url))
            // Backup decode gets the same sanitize/cap as headers
            // (audit v2.31): bidi titles and private support URLs
            // must not ride in through a backup file.
            var rawTitle: String? = Profile.sanitizeName(MiniJson.str(m, "title", ""))
            (s)!!.title = capCounted(rawTitle, 120, dropped)
            var rawAnnounce: String? = Profile.sanitizeName(MiniJson.str(m, "announce", ""))
            (s)!!.announce = capCounted(rawAnnounce, 500, dropped)
            var su: String? = MiniJson.str(m, "supportUrl", "")
            (s)!!.supportUrl = (if (((((su)!!.length <= 500) && (su)!!.startsWith("https://")) && (Subscription.validateUrl(su))!!.isEmpty())) su else { if ((su)!!.isNotEmpty()) (dropped)!![0]++; "" })
            var wp: String? = MiniJson.str(m, "webPageUrl", "")
            (s)!!.webPageUrl = (if (((((wp)!!.length <= 500) && (wp)!!.startsWith("https://")) && (Subscription.validateUrl(wp))!!.isEmpty())) wp else { if ((wp)!!.isNotEmpty()) (dropped)!![0]++; "" })
            (s)!!.uploadBytes = MiniJson.lng(m, "upload", (-(1)).toLong())
            (s)!!.downloadBytes = MiniJson.lng(m, "download", (-(1)).toLong())
            (s)!!.totalBytes = MiniJson.lng(m, "total", (-(1)).toLong())
            (s)!!.expireAtSec = Subscription.clampExpireSec(
                MiniJson.lng(m, "expire", (-(1)).toLong()))
            var interval: Long = MiniJson.lng(m, "intervalHours", (-(1)).toLong())
            (s)!!.updateIntervalHours = ((if ((interval < (0).toLong())) (-(1)).toLong() else Math.min(interval, 8760L))).toLong()
            var updated: Long = MiniJson.lng(m, "lastUpdatedAt", (0).toLong())
            (s)!!.lastUpdatedAt = ((if (((updated < (0).toLong()) || (updated > (System.currentTimeMillis() + 86400000L)))) (0).toLong() else updated)).toLong()
            (s)!!.autoUpdate = MiniJson.bool(m, "autoUpdate", true)
            (s)!!.enabled = MiniJson.bool(m, "enabled", true)
            (s)!!.lastError = MiniJson.str(m, "lastError", "")
            (s)!!.lastError = capCounted((s)!!.lastError, 512, dropped)
            var qp: String? = MiniJson.str(m, "quotaPeriod", "")
            (s)!!.quotaPeriod = capCounted(qp, 64, dropped)
            var limit: Long = MiniJson.lng(m, "deviceLimit", (-(1)).toLong())
            (s)!!.deviceLimit = (if ((limit < (0).toLong())) -(1) else (Math.min(limit, 100000L)).toInt())
            var ut: String? = Profile.sanitizeName(MiniJson.str(m, "userTitle", ""))
            (s)!!.userTitle = capCounted(ut, 120, dropped)
            (s)!!.userAgent = clearIfOver(MiniJson.str(m, "userAgent", ""), 256, dropped) /* v303-6: decode caps (stricter clear-if-over) */
            var ch: Any? = (m)!!.`get`("customHeaders")
            if (((ch != null) && !((ch is MutableMap<*, *>)))) {
                (dropped)!![0]++
            }
            if ((ch is MutableMap<*, *>)) {
                __loop31@ for (e in ((((ch) as MutableMap<*, *>?))!!.entries)!!) {
                    // Oversized/excess headers are dropped AND
                    // counted (audit v2.72), never silently
                    // truncated: a truncated credential header is
                    // a wrong credential sent to the panel.
                    if ((((s)!!.customHeaders)!!.size >= 32)) {
                        (dropped)!![0]++
                        continue@__loop31
                    }
                    // Header injection / wrong type (audit v2.73):
                    // CR/LF or control chars in key/value, a
                    // non-token key, or a non-String value (number,
                    // bool, map, list stringified) are dropped and
                    // counted, never sent to the panel as-is.
                    if ((!(((e)!!.key is String)) || !(((e)!!.value is String)))) {
                        (dropped)!![0]++
                        continue@__loop31
                    }
                    var k: String? = (((e)!!.key) as String?)
                    var v: String? = (((e)!!.value) as String?)
                    if ((((((k)!!.isEmpty() || ((k)!!.length > 128)) || ((v)!!.length > 1024)) || !((k)!!.matches(Regex("[!#\$%&'*+\\-.^_`|~0-9A-Za-z]+")))) || ((v)!!.chars())!!.anyMatch({ c -> (((c < 0x20) && (c != ('\t').toInt())) || (c == 0x7f)) }))) {
                        (dropped)!![0]++
                        continue@__loop31
                    }
                    ((s)!!.customHeaders)!!.put(k, v)
                }
            }
            (s)!!.filterInclude = clearIfOver(MiniJson.str(m, "filterInclude", ""), 512, dropped)
            (s)!!.filterExclude = clearIfOver(MiniJson.str(m, "filterExclude", ""), 4096, dropped)
            (s)!!.filterRegexInclude = clearIfOver(MiniJson.str(m, "filterRegexInclude", ""), 512, dropped)
            (s)!!.filterRegexExclude = clearIfOver(MiniJson.str(m, "filterRegexExclude", ""), 512, dropped)
            (s)!!.overrideAddress = clearIfOver(MiniJson.str(m, "overrideAddress", ""), 256, dropped)
            var op: Long = MiniJson.lng(m, "overridePort", (0).toLong())
            (s)!!.overridePort = (if (((op < (0).toLong()) || (op > (65535).toLong()))) 0 else (op).toInt())
            var ui: Long = MiniJson.lng(m, "userIntervalHours", (-(1)).toLong())
            (s)!!.userIntervalHours = ((if ((ui < (0).toLong())) (-(1)).toLong() else Math.min(ui, 8760L))).toLong()
            (s)!!.allowInsecureHttp = MiniJson.bool(m, "allowInsecureHttp", false)
            (s)!!.fetchProxyId = clearIfOver(MiniJson.str(m, "fetchProxyId", ""), 128, dropped)
            (s)!!.exitProxyId = clearIfOver(MiniJson.str(m, "exitProxyId", ""), 128, dropped)
            var fc: Long = MiniJson.lng(m, "failCount", 0L)
            (s)!!.failCount = if (fc < 0L) 0
                else Math.min(fc, 100000L).toInt()
            var nr: Long = MiniJson.lng(m, "nextRetryAtMs", 0L)
            (s)!!.nextRetryAtMs = if (nr < 0L
                || nr > System.currentTimeMillis()
                    + Subscription.MAX_BACKOFF_MS + 86400000L) 0L
                else nr
            run {
                // qa vc31100: backoff is at most 6h, so a restored/
                // forged nextRetryAt further out must not block
                // auto-update for days (was capped at +7d).
                var now309 = System.currentTimeMillis()
                (s)!!.lastAttemptAt = MiniJson.lng(m,"lastAttemptAt",0L).coerceIn(0L,now309)
                (s)!!.nextRetryAt = MiniJson.lng(m,"nextRetryAt",0L).coerceIn(0L,now309 + 6L*3600000L)
                (s)!!.consecutiveFailures = MiniJson.lng(m,"consecutiveFailures",0L).coerceIn(0L,32L).toInt()
            }
            return s
        }
        /**
             * Migrate v1.1 storage: profiles JSON array [{link,sub,ping}],
             * single subUrl, selected id in the old hashCode-port format.
             * Profiles/settings/selected are preserved; the old selected id is
             * mapped to the new canonical id by recomputing the legacy formula.
             */
        /** Validate one user asset; "" = ok. Internal geo
         *  names are refused so a user asset can never
         *  shadow geoip/geosite/psiphon data. */
        @JvmStatic fun userAssetError(name: String?,
                url: String?): String {
            return userAssetError(name, url, "")
        }
        /** As above, plus the optional publisher SHA-256:
         *  when present it must be exactly 64 hex chars. */
        @JvmStatic fun userAssetError(name: String?,
                url: String?, sha256: String?): String {
            var n: String = (name ?: "").trim { it <= ' ' }
            var u: String = (url ?: "").trim { it <= ' ' }
            if (!n.matches(Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,63}\\.dat"))) {
                return "user-asset-name"
            }
            if (n.lowercase(java.util.Locale.ROOT) in listOf(
                    "geoip.dat", "geosite.dat",
                    "geoip-only-cn-private.dat",
                    "psiphon_servers.dat")) {
                return "user-asset-internal"
            }
            if (u.length > 2048
                    || !u.lowercase(java.util.Locale.ROOT)
                        .startsWith("https://")
                    || !(Subscription.validateUrl(u) ?: "").isEmpty()) {
                return "user-asset-url"
            }
            try {
                if (java.net.URI(u).rawUserInfo != null) {
                    return "user-asset-url"
                }
            } catch (e: Exception) { return "user-asset-url" }
            var sha: String = (sha256 ?: "").trim { it <= ' ' }
            if (sha.isNotEmpty()
                    && !sha.matches(Regex("[0-9a-fA-F]{64}"))) {
                return "user-asset-sha256"
            }
            return ""
        }
        /** Parse the stored user-asset list ("name=url" per
         *  line, optionally "name=url#sha256=<64hex>" with
         *  the publisher checksum appended to the URL part;
         *  a space before #sha256= is also accepted. Old
         *  lines without a checksum parse unchanged).
         *  Invalid/duplicate lines are skipped. */
        @JvmStatic fun parseUserAssets(text: String?):
                MutableList<UserAsset?> {
            var out: MutableList<UserAsset?> = ArrayList()
            var seen: MutableSet<String?> = HashSet()
            for (line in (text ?: "").split("\n")) {
                var t: String = line.trim { it <= ' ' }
                var eq: Int = t.indexOf('=')
                if (eq <= 0) continue
                var a: UserAsset = UserAsset()
                a.name = t.substring(0, eq).trim { it <= ' ' }
                var rest: String = t.substring(eq + 1)
                    .trim { it <= ' ' }
                var shaMark: Int = rest.lowercase(
                    java.util.Locale.ROOT)
                    .lastIndexOf("#sha256=")
                if (shaMark >= 0) {
                    a.sha256 = rest.substring(shaMark + 8)
                        .trim { it <= ' ' }
                        .lowercase(java.util.Locale.ROOT)
                    rest = rest.substring(0, shaMark)
                        .trim { it <= ' ' }
                }
                a.url = rest
                if (userAssetError(a.name, a.url, a.sha256)
                        .isNotEmpty()) {
                    continue
                }
                if (!seen.add((a.name ?: "")
                        .lowercase(java.util.Locale.ROOT))) {
                    continue
                }
                out.add(a)
                if (out.size >= 32) break
            }
            return out
        }
        @JvmStatic fun serializeUserAssets(
                assets: MutableList<UserAsset?>?): String {
            var sb: StringBuilder = StringBuilder()
            var seen58: MutableSet<String?> = HashSet()
            var count58: Int = 0
            for (a in (assets ?: ArrayList())) {
                if (a == null) continue
                if (count58 >= 32) break
                if (userAssetError(a.name, a.url, a.sha256)
                        .isNotEmpty()) {
                    continue
                }
                if (!seen58.add((a.name ?: "")
                        .lowercase(java.util.Locale.ROOT))) {
                    continue
                }
                count58++
                if (sb.length > 0) sb.append("\n")
                sb.append(a.name).append('=').append(a.url)
                var sha: String = (a.sha256 ?: "")
                    .trim { it <= ' ' }
                if (sha.isNotEmpty()) {
                    sb.append("#sha256=").append(
                        sha.lowercase(java.util.Locale.ROOT))
                }
            }
            return sb.toString()
        }
        @JvmStatic fun migrateLegacy(profilesJson: String?, subUrl: String?, legacySelectedId: String?): StoreData.Data? {
            var d: StoreData.Data? = StoreData.Data()
            var sub: Subscription? = null
            if (((subUrl != null) && !(((subUrl)!!.trim { it <= ' ' })!!.isEmpty()))) {
                sub = Subscription((subUrl)!!.trim { it <= ' ' })
                ((d)!!.subscriptions)!!.add(sub)
            }
            var legacyToNew: MutableMap<String?, String?>? = LinkedHashMap<String?, String?>()
            try {
                var arr: Any? = MiniJson.parse((if ((profilesJson == null)) "[]" else profilesJson))
                if (arr != null && !(arr is MutableList<*>)) {
                    // Wrong-shape legacy blob: counted, so the
                    // original is never deleted as "migrated".
                    (d)!!.droppedRecords++
                }
                if ((arr is MutableList<*>)) {
                    __loop32@ for (o in (((arr) as MutableList<Any?>?))!!) {
                        if ((((d)!!.profiles)!!.size >= MAX_PROFILES)) {
                            (d)!!.droppedRecords++
                            continue@__loop32
                        }
                        if (!((o is MutableMap<*, *>))) {
                            (d)!!.droppedRecords++
                            continue@__loop32
                        }
                        var m: MutableMap<String?, Any?>? = ((o) as MutableMap<String?, Any?>?)
                        var link: String? = MiniJson.str(m, "link", "")
                        var parsed: MutableList<Profile?>? = Profile.parseImport(link)
                        if ((parsed)!!.isEmpty()) {
                            (d)!!.droppedRecords++
                            continue@__loop32
                        }
                        var p: Profile? = (parsed)!!.`get`(0)
                        (p)!!.subscription = capStr(MiniJson.str(m, "sub", ""), Subscription.MAX_URL_CHARS)
                        (p)!!.pingMs = clampPing(MiniJson.lng(m, "ping", (-(2)).toLong()))
                        (p)!!.tcpPingMs = clampPing(MiniJson.lng(m, "tcpPing", (-(2)).toLong()))
                        var kind: String? = MiniJson.str(m, "lastPingKind", "")
                        (p)!!.lastPingKind = (if (("tcp".equals(kind) || "real".equals(kind))) kind else "")
                        var legacyName: String? = Profile.sanitizeName(MiniJson.str(m, "name", ""))
                        if (!((legacyName)!!.isEmpty())) {
                            (p)!!.name = legacyName
                        }
                        if (((sub != null) && ((p)!!.subscription)!!.equals((sub)!!.url))) {
                            (p)!!.subscriptionId = (sub)!!.id
                            (p)!!.manual = false
                            if (((p)!!.subscription)!!.isEmpty()) {
                                (p)!!.subscription = (sub)!!.url
                            }
                        } else {
                            (p)!!.manual = true
                        }
                        var legacyId: String? = ((java.lang.String.valueOf(java.lang.Integer.toHexString((link)!!.hashCode())) + "-") + (p)!!.port)
                        // hashCode collision: ambiguous, never remap
                        // selection to a different server (audit v2.38).
                        var prevLegacy: String? = (legacyToNew)!!.putIfAbsent(legacyId, (p)!!.id)
                        if (((prevLegacy != null) && !((prevLegacy)!!.equals((p)!!.id)))) {
                            (legacyToNew)!!.put(legacyId, "")
                        }
                        ((d)!!.profiles)!!.add(p)
                    }
                }
            } catch (ignored: Exception) {
                // Corrupt legacy blob: start empty rather than crash; caller
                // keeps the legacy keys if encoding the migration fails.
                (d)!!.droppedRecords++
            }
            var beforeDedupe: Int = ((d)!!.profiles)!!.size
            (d)!!.profiles = ArrayList<Profile?>(Subscription.dedupe((d)!!.profiles))
            (d)!!.droppedRecords = ((d)!!.droppedRecords + (beforeDedupe - ((d)!!.profiles)!!.size))
            if (((legacySelectedId != null) && !(((legacyToNew)!!.getOrDefault(legacySelectedId, ""))!!.isEmpty()))) {
                (d)!!.selectedId = (legacyToNew)!!.`get`(legacySelectedId)
            } else if (((legacySelectedId == null) && !(((d)!!.profiles)!!.isEmpty()))) {
                (d)!!.selectedId = (((d)!!.profiles)!!.`get`(0))!!.id
            }
            return d
        }
        /** Previous healthy encrypted blob (dataEncPrev):
         *  rotated in the same commit as the new primary,
         *  beside the backup generations. No readable
         *  plaintext backup is kept (final decision). */
        const val PREV_KEY: String = "dataEncPrev"
        /** Consent keys whose profile no longer exists (v3.04
         *  P0): consent lives in prefs keyed by profile id, so
         *  deleting a profile left its consent behind and
         *  re-importing the same id resurrected it without a
         *  fresh confirmation. These keys must be removed when
         *  the profile set is saved/opened healthy; consent for
         *  surviving profiles is untouched. */
        @JvmStatic fun staleAllowInsecureKeys(prefKeys: Collection<String?>?,
                liveProfileIds: Collection<String?>?): List<String> {
            val live = HashSet<String?>()
            if (liveProfileIds != null) live.addAll(liveProfileIds)
            val out = ArrayList<String>()
            if (prefKeys == null) return out
            for (k in prefKeys) {
                if (k != null) {
                    for (prefix in listOf(
                            "allowInsecureProfile:",
                            "allowInsecurePin:",
                            "allowInsecurePinEndpoint:")) {
                        if (k.startsWith(prefix)
                                && !live.contains(
                                    k.substring(prefix.length))) {
                            out.add(k)
                        }
                    }
                }
            }
            return out
        }
        /** Consent ids to clear after a successful save: every
         *  candidate identity (before, fresh, removed or remapped)
         *  that is absent from the final saved profile set. An id
         *  still present in the final set keeps its consent, so a
         *  temporary intermediate absence never clears it. */
        @JvmStatic fun consentIdsToClear(candidateIds: Collection<String?>?,
                finalProfileIds: Collection<String?>?): List<String> {
            val finalIds = HashSet<String?>()
            if (finalProfileIds != null) finalIds.addAll(finalProfileIds)
            val out = ArrayList<String>()
            if (candidateIds == null) return out
            for (id in candidateIds) {
                if (!id.isNullOrEmpty() && !finalIds.contains(id)
                        && !out.contains(id)) {
                    out.add(id)
                }
            }
            return out
        }
        /** Snapshot integrity checksum (item 68): a torn
         *  clear+rewrite is detected and never restored. */
        /** Main prefs are the live, intact store (v3.04 P0):
         *  schema marker plus a data blob are present, so a
         *  settings key missing from main was deleted on
         *  purpose (or by the app), not lost to a reset. The
         *  snapshot must follow main then, deletions included,
         *  instead of resurrecting the deleted key on a later
         *  restore. A reset/partial main has neither marker. */
    }
}
