package com.ali.icyng

import android.content.Context
import android.os.UserManager
import java.io.File

/**
 * First-run migration for features removed in fix6 (Root mode
 * and Tor). This is teardown/scrub only: there is no toggle,
 * setup or activation path here, and nothing in this file can
 * start Root or Tor. The only `su` invocation in the source
 * tree is the bounded orphan teardown below.
 *
 * Generated state from the removed features is deleted:
 * files/root (scripts + credential config), files/tor (engine
 * state incl. cached bridge data) and files/aether/tor (the
 * Aether Tor bridge cache). Stored user data is NOT touched:
 * the stored rootMode value, tor:// profiles and a stored
 * tor_pt choice are preserved and fail closed by name at
 * connect time (NR:root-removed / unsupported:tor-removed)
 * until the user explicitly changes them.
 *
 * The one bounded exception: when a previous version died
 * with live Root state installed (persisted rootStateActive
 * marker), the only way to remove the live iptables/helper
 * state is the teardown script that version itself wrote
 * owner-only into files/root. It is run once via su, only
 * when the marker is present, only from its exact canonical
 * path inside files/root, with a bounded execution time; on
 * success the whole files/root tree and the marker are
 * deleted, so the script destroys itself with the state it
 * cleaned. If anything about the marker, the script or the
 * teardown itself is not provably clean, marker and script
 * stay for a retry on a later scrubAsync call and nothing
 * is claimed clean. Once no marker and no generated state
 * remain, this migration is a no-op.
 *
 * fix7 hardening (audit D1-D5): the su run is serialized,
 * its whole visible process tree is killed and waited dead
 * on timeout, the once-per-process latch is taken only
 * after a completed scrub (deferred attempts re-arm), the
 * connect path can see an in-flight teardown through
 * scrubBlocksConnect(), an unreadable marker is never read
 * as marker-false, and every delete is lstat/no-follow so a
 * planted symlink is unlinked itself, never its target.
 */
object RemovedFeatures {
    /** True only while an orphan teardown su run is in
     *  flight (claimed just before the final session
     *  recheck, cleared only after the process tree is
     *  dead). The service connect path must not start a
     *  session while this is true. */
    @Volatile var scrubInFlight: Boolean = false

    fun scrubBlocksConnect(): Boolean {
        return scrubInFlight
    }

    // D2: latched only after a completed scrub (nothing
    // remains). A deferred attempt (user locked, session
    // running/connecting, marker/script/teardown not yet
    // clean) leaves this false so the next scrubAsync call
    // retries instead of the scrub being lost for the
    // whole process lifetime.
    @Volatile private var scrubCompleted: Boolean = false
    @Volatile private var scrubRunning: Boolean = false

    // D1: su executions are serialized (ported from the
    // removed root executor): a timed-out teardown can never
    // keep running concurrently with a retry.
    private val execLock = Any()

    /** Scrub generated Root/Tor state off the caller's
     *  thread (su teardown can block). Safe to call from
     *  Application.onCreate and BootReceiver on every
     *  start: calls are no-ops while a scrub is running
     *  and after one has completed; a deferred or failed
     *  attempt is retried by the next call. */
    @JvmStatic fun scrubAsync(ctx: Context?) {
        if (ctx == null) return
        synchronized(this) {
            if (scrubCompleted || scrubRunning) return
            scrubRunning = true
        }
        val appCtx = ctx.applicationContext ?: ctx
        try {
            Thread({
                try {
                    val done = try {
                        scrub(appCtx)
                    } catch (t: Throwable) {
                        logNamed(
                            "removed-features: scrub failed " +
                                "(scrub-failed); will retry on " +
                                "next scrub call")
                        false
                    }
                    if (done) {
                        synchronized(this) {
                            scrubCompleted = true
                        }
                    }
                } finally {
                    synchronized(this) {
                        scrubRunning = false
                    }
                }
            }, "removed-features-scrub").start()
        } catch (t: Throwable) {
            synchronized(this) {
                scrubRunning = false
            }
        }
    }

    private fun logNamed(msg: String) {
        try {
            IcyVpnService.logRaw(msg)
        } catch (ignored: Throwable) {
        }
    }

    /** D2: credential-encrypted storage (filesDir, the
     *  marker prefs) is unavailable before first unlock
     *  (direct boot). Defer instead of reading an empty
     *  view, deleting nothing and latching. An unknown
     *  answer defers too: never latch pre-unlock. */
    private fun isUserUnlocked(ctx: Context): Boolean {
        return try {
            val um = ctx.getSystemService(UserManager::class.java)
            um != null && um.isUserUnlocked
        } catch (ignored: Throwable) {
            false
        }
    }

    private fun sessionActive(): Boolean =
        IcyVpnService.running ||
            IcyVpnService.statusCode ==
                IcyVpnService.ST_CONNECTING

    /** True only when the scrub completed and nothing
     *  remains; false defers/retries on the next call. */
    private fun scrub(ctx: Context): Boolean {
        if (!isUserUnlocked(ctx)) {
            logNamed(
                "removed-features: scrub deferred, user " +
                    "locked or unlock state unknown " +
                    "(user-locked); will retry on next " +
                    "scrub call")
            return false
        }
        val filesDir = ctx.filesDir
        if (filesDir == null) {
            logNamed(
                "removed-features: scrub deferred, no " +
                    "files dir (files-dir-unavailable); " +
                    "will retry on next scrub call")
            return false
        }
        // Tor generated state: no live process can exist in
        // this version (the engine is gone), so plain
        // no-follow delete (D5).
        val torGone = deleteTree(File(filesDir, "tor"))
        val aetherTorGone =
            deleteTree(File(File(filesDir, "aether"), "tor"))
        val lyrebirdGone =
            deleteTree(File(filesDir, "lyrebird"))
        val ptStateGone =
            deleteTree(File(filesDir, "pt_state"))
        val torClean = torGone && aetherTorGone &&
            lyrebirdGone && ptStateGone
        // Root generated state.
        val rootDir = File(filesDir, "root")
        val teardown = File(rootDir, "teardown.sh")
        when (readMarker(ctx)) {
            Marker.UNREADABLE -> {
                // D4: never read an unreadable marker as
                // marker-false: files/root and the unrun
                // teardown script stay exactly as they are.
                return false
            }
            Marker.FALSE -> {
                // No live Root state was ever left
                // installed: the scripts/credential config
                // are dead files.
                val rootGone = deleteTree(rootDir)
                if (!torClean || !rootGone) {
                    logNamed(
                        "removed-features: scrub incomplete, " +
                            "generated state remains " +
                            "(scrub-delete-incomplete); will " +
                            "retry on next scrub call")
                    return false
                }
                return true
            }
            Marker.TRUE -> {
                // Live orphan state from a previous version.
            }
        }
        // Never tear orphan state down under a
        // running/connecting session of this version;
        // retry on the next scrub call instead (D2).
        if (sessionActive()) {
            logNamed(
                "removed-features: orphan root teardown " +
                    "deferred, session running or connecting " +
                    "(session-active); marker and script " +
                    "kept, will retry on next scrub call")
            return false
        }
        // D4/D5: exact canonical script, regular file, not
        // a symlink, owner-only; files/root itself not a
        // symlink. Every rejection logs by name, keeps
        // marker and files, and does not run anything.
        validateTeardownScript(rootDir, teardown)
            ?: return false
        // D3: claim the in-flight window BEFORE the final
        // session recheck, so a connect starting after
        // this point sees scrubBlocksConnect() == true,
        // and a session that started during validation is
        // seen by the recheck. Cleared only after the su
        // process tree is provably dead (D1).
        scrubInFlight = true
        val tornDown = try {
            if (sessionActive()) {
                logNamed(
                    "removed-features: orphan root teardown " +
                        "deferred, session started before " +
                        "teardown (session-active); marker " +
                        "and script kept, will retry on " +
                        "next scrub call")
                false
            } else {
                // Revalidate immediately before running:
                // the script/root must still be exactly
                // what was checked above.
                val canonicalScript =
                    validateTeardownScript(rootDir, teardown)
                if (canonicalScript == null) {
                    false
                } else {
                    runSuScript(canonicalScript, 15000L)
                }
            }
        } finally {
            scrubInFlight = false
        }
        if (!tornDown) {
            // Marker and script stay for a retry; nothing
            // is claimed clean. (The session-active and
            // validation branches above already logged
            // their named reason.)
            logNamed(
                "removed-features: orphan root teardown " +
                    "incomplete; marker and script kept, " +
                    "will retry on next scrub call")
            return false
        }
        // Teardown provably ran clean. Clear the marker
        // first: if that fails, script and files stay so
        // the (idempotent) teardown can be retried,
        // instead of stranding a marker whose script was
        // already deleted.
        if (!clearMarker(ctx)) {
            logNamed(
                "removed-features: orphan root state torn " +
                    "down but marker clear failed " +
                    "(marker-clear-failed); script kept, " +
                    "will retry on next scrub call")
            return false
        }
        // Self-deleting: script and credential config go
        // with the state they cleaned.
        val rootGone = deleteTree(rootDir)
        if (!rootGone || !torClean) {
            logNamed(
                "removed-features: orphan root state torn " +
                    "down but generated state remains " +
                    "(scrub-delete-incomplete); will retry " +
                    "on next scrub call")
            return false
        }
        logNamed(
            "removed-features: orphan root state torn down")
        return true
    }

    private enum class Marker { TRUE, FALSE, UNREADABLE }

    /** D4: distinguish marker-unreadable from marker-false.
     *  Store.getBool swallows ClassCastException and
     *  returns the default, which would read a
     *  type-mismatched marker as false and delete the
     *  unrun teardown script; so construct Store (a throw
     *  there is unreadable, never false) and then read the
     *  same "icyng" prefs Store uses, raw, where a type
     *  mismatch throws. */
    private fun readMarker(ctx: Context): Marker {
        try {
            Store(ctx)
        } catch (t: Throwable) {
            logNamed(
                "removed-features: rootStateActive marker " +
                    "unreadable (marker-unreadable: store error); keeping files/root and teardown " +
                    "script, will retry on next scrub call")
            return Marker.UNREADABLE
        }
        return try {
            val prefs = ctx.getSharedPreferences(
                "icyng", Context.MODE_PRIVATE)
            if (prefs.getBoolean("rootStateActive", false)) {
                Marker.TRUE
            } else {
                Marker.FALSE
            }
        } catch (cce: ClassCastException) {
            logNamed(
                "removed-features: rootStateActive marker " +
                    "unreadable (marker-unreadable: type mismatch); keeping files/root and " +
                    "teardown script, will retry on next " +
                    "scrub call")
            Marker.UNREADABLE
        } catch (t: Throwable) {
            logNamed(
                "removed-features: rootStateActive marker " +
                    "unreadable (marker-unreadable: read " +
                    "error); keeping files/root and teardown " +
                    "script, will retry on next scrub call")
            Marker.UNREADABLE
        }
    }

    private fun clearMarker(ctx: Context): Boolean {
        return try {
            Store(ctx).setBoolCommit("rootStateActive", false)
        } catch (ignored: Throwable) {
            false
        }
    }

    /** D4/D5 validation. Returns the exact canonical
     *  script path to run, or null after logging the
     *  named reason; on null the caller keeps marker and
     *  files and runs nothing. */
    private fun validateTeardownScript(
            rootDir: File, teardown: File): String? {
        val rootMode = lstatMode(rootDir)
        if (rootMode == -1) {
            if (!existsNoFollow(rootDir)) {
                // D4: marker present but teardown.sh (and
                // its directory) missing: keep the marker,
                // never clear/delete silently.
                logNamed(
                    "removed-features: rootStateActive " +
                        "marker present but teardown.sh " +
                        "missing (teardown-script-missing); " +
                        "keeping marker, will retry on " +
                        "next scrub call")
            } else if (isSymlinkNoFollow(rootDir)) {
                logNamed(
                    "removed-features: files/root is a " +
                        "symlink (teardown-root-symlink); " +
                        "keeping marker and files, not " +
                        "running teardown")
            } else {
                logNamed(
                    "removed-features: files/root mode " +
                        "unreadable " +
                        "(teardown-root-mode-unreadable); " +
                        "keeping marker and files, not " +
                        "running teardown")
            }
            return null
        }
        if (isSymlinkMode(rootMode)) {
            logNamed(
                "removed-features: files/root is a symlink " +
                    "(teardown-root-symlink); keeping " +
                    "marker and files, not running teardown")
            return null
        }
        if (!isDirMode(rootMode)) {
            logNamed(
                "removed-features: files/root is not a " +
                    "directory (teardown-root-not-directory); " +
                    "keeping marker and files, not running " +
                    "teardown")
            return null
        }
        val scriptMode = lstatMode(teardown)
        if (scriptMode == -1) {
            if (!existsNoFollow(teardown)) {
                logNamed(
                    "removed-features: rootStateActive " +
                        "marker present but teardown.sh " +
                        "missing (teardown-script-missing); " +
                        "keeping marker, will retry on " +
                        "next scrub call")
            } else if (isSymlinkNoFollow(teardown)) {
                logNamed(
                    "removed-features: teardown.sh is a " +
                        "symlink (teardown-script-symlink); " +
                        "keeping marker and files, not " +
                        "running teardown")
            } else {
                logNamed(
                    "removed-features: teardown.sh mode " +
                        "unreadable " +
                        "(teardown-script-mode-unreadable); " +
                        "keeping marker and files, not " +
                        "running teardown")
            }
            return null
        }
        if (isSymlinkMode(scriptMode)) {
            logNamed(
                "removed-features: teardown.sh is a symlink " +
                    "(teardown-script-symlink); keeping " +
                    "marker and files, not running teardown")
            return null
        }
        if (!isRegularMode(scriptMode)) {
            logNamed(
                "removed-features: teardown.sh is not a " +
                    "regular file " +
                    "(teardown-script-not-regular-file); " +
                    "keeping marker and files, not running " +
                    "teardown")
            return null
        }
        // Owner-only where feasible: the previous version
        // wrote the script 0600. Require owner read, no
        // group/other bits and no setuid/setgid; anything
        // else is not the script that version wrote.
        val perm = scriptMode and 0xFFF // 07777
        if ((perm and 0x100) == 0 || // owner read
                (perm and 0x03F) != 0 || // group/other 0077
                (perm and 0xC00) != 0) { // setuid/setgid
            logNamed(
                "removed-features: teardown.sh is not " +
                    "owner-only " +
                    "(teardown-script-mode-not-owner-only); " +
                    "keeping marker and files, not running " +
                    "teardown")
            return null
        }
        val canonicalRoot = try {
            rootDir.canonicalPath
        } catch (t: Throwable) {
            logNamed(
                "removed-features: files/root canonical " +
                    "path unreadable " +
                    "(teardown-canonical-unreadable); " +
                    "keeping marker and files, not running " +
                    "teardown")
            return null
        }
        val canonicalScript = try {
            teardown.canonicalPath
        } catch (t: Throwable) {
            logNamed(
                "removed-features: teardown.sh canonical " +
                    "path unreadable " +
                    "(teardown-canonical-unreadable); " +
                    "keeping marker and files, not running " +
                    "teardown")
            return null
        }
        // D5/D4: exactly canonicalRoot + "/teardown.sh",
        // not merely somewhere under files/root. A
        // canonical escape is logged by name on every
        // attempt and keeps marker and files.
        if (canonicalScript != canonicalRoot + "/teardown.sh") {
            logNamed(
                "removed-features: teardown.sh canonical " +
                    "path escapes files/root " +
                    "(canonical-escape); keeping marker " +
                    "and files, not running teardown")
            return null
        }
        // The path is interpolated into `sh '<path>'`:
        // only the plain app-private path shape may run.
        if (canonicalScript.any { c ->
                !(c in 'a'..'z' || c in 'A'..'Z' ||
                    c in '0'..'9' || c == '/' || c == '.' ||
                    c == '_' || c == '-') }) {
            logNamed(
                "removed-features: teardown.sh path is " +
                    "not a plain app-private path " +
                    "(teardown-script-path-unsafe); keeping " +
                    "marker and files, not running teardown")
            return null
        }
        return canonicalScript
    }

    /** st_mode via Os.lstat reflection (no-follow, same
     *  pattern as BindShim), or -1 when the path does not
     *  exist or lstat is unavailable. */
    private fun lstatMode(f: File): Int {
        return try {
            val osCls = Class.forName("android.system.Os")
            val st = osCls.getMethod("lstat", String::class.java)
                .invoke(null, f.absolutePath)
            st.javaClass.getField("st_mode").getInt(st)
        } catch (ignored: Throwable) {
            -1
        }
    }

    private fun isSymlinkMode(mode: Int): Boolean =
        (mode and 0xF000) == 0xA000 // S_IFMT / S_IFLNK

    private fun isDirMode(mode: Int): Boolean =
        (mode and 0xF000) == 0x4000 // S_IFMT / S_IFDIR

    private fun isRegularMode(mode: Int): Boolean =
        (mode and 0xF000) == 0x8000 // S_IFMT / S_IFREG

    private fun existsNoFollow(f: File): Boolean {
        if (lstatMode(f) != -1) return true
        return try {
            f.exists() || isSymlinkNoFollow(f)
        } catch (ignored: Throwable) {
            false
        }
    }

    private fun isSymlinkNoFollow(f: File): Boolean {
        val mode = lstatMode(f)
        if (mode != -1) return isSymlinkMode(mode)
        return try {
            f.canonicalFile != f.absoluteFile
        } catch (ignored: Throwable) {
            false
        }
    }

    /** D5: lstat/no-follow delete. A symlink (at the top
     *  of files/tor, files/aether/tor, files/root, or any
     *  child) is unlinked itself; its target's contents
     *  are never listed or deleted. True only when the
     *  path is provably gone afterwards. */
    private fun deleteTree(f: File): Boolean {
        return try {
            val mode = lstatMode(f)
            if (mode == -1) {
                if (!existsNoFollow(f)) return true
                // lstat unavailable but something exists:
                // no-follow fallback, same discipline.
                if (isSymlinkNoFollow(f)) {
                    f.delete() // the link itself only
                    return !existsNoFollow(f)
                }
                if (f.isDirectory) {
                    var childrenGone = true
                    val children = f.listFiles()
                    if (children != null) {
                        for (child in children) {
                            if (!deleteTree(child)) {
                                childrenGone = false
                            }
                        }
                    }
                    f.delete()
                    return childrenGone && !existsNoFollow(f)
                }
                f.delete()
                return !existsNoFollow(f)
            }
            if (isSymlinkMode(mode)) {
                f.delete() // the link itself only
                return !existsNoFollow(f)
            }
            if (isDirMode(mode)) {
                val children = f.listFiles()
                // Recheck before recursing: if the real
                // directory was swapped for a symlink
                // after lstat, do not follow it into the
                // target's contents.
                val modeAfterList = lstatMode(f)
                if (modeAfterList == -1 ||
                        isSymlinkMode(modeAfterList) ||
                        !isDirMode(modeAfterList)) {
                    return !existsNoFollow(f)
                }
                var childrenGone = true
                if (children != null) {
                    for (child in children) {
                        if (!deleteTree(child)) {
                            childrenGone = false
                        }
                    }
                }
                f.delete()
                return childrenGone && !existsNoFollow(f)
            }
            f.delete()
            !existsNoFollow(f)
        } catch (ignored: Throwable) {
            !existsNoFollow(f)
        }
    }

    // ---- D1: bounded su run with process-tree kill ----
    // Ported from the removed root executor killTree/execFixed:
    // destroyForcibly on `su` alone leaves the sh/helper/
    // iptables children running, so descendants are found
    // via /proc ppid links, killed, and waited dead.
    // Root-owned descendants may refuse an app-uid kill
    // and hidepid may hide them from /proc; serialization
    // (execLock) plus scrubInFlight held until `su` and
    // every visible descendant are dead is the guarantee
    // available here, and failure keeps marker + script.

    /** A process identity: pid + /proc starttime, so a
     *  reused pid is never mistaken for (or killed as)
     *  the original descendant. */
    private data class ProcRef(
        val pid: Long, val startTime: Long)

    private class StatInfo(
        val ref: ProcRef, val ppid: Long, val state: String)

    private fun readStat(pid: Long): StatInfo? {
        val stat = try {
            File("/proc/" + pid + "/stat").readText()
        } catch (ignored: Throwable) {
            return null
        }
        val close = stat.lastIndexOf(')')
        if (close < 0 || close + 2 >= stat.length) return null
        val rest = stat.substring(close + 2).split(' ')
        // rest[0]=state (field 3), rest[1]=ppid (field 4),
        // rest[19]=starttime (field 22).
        if (rest.size <= 19) return null
        val ppid = rest[1].toLongOrNull() ?: return null
        val startTime = rest[19].toLongOrNull() ?: return null
        return StatInfo(ProcRef(pid, startTime), ppid, rest[0])
    }

    private fun descendantRefs(rootPid: Long): List<ProcRef> {
        val byPpid = HashMap<Long, MutableList<StatInfo>>()
        val dirs = File("/proc").listFiles()
            ?: return emptyList()
        for (d in dirs) {
            val pid = d.name.toLongOrNull() ?: continue
            if (pid == rootPid) continue
            val info = readStat(pid) ?: continue
            if (info.state == "Z") continue // already dead
            byPpid.getOrPut(info.ppid) { ArrayList() }
                .add(info)
        }
        val out = ArrayList<ProcRef>()
        val seen = HashSet<Long>()
        seen.add(rootPid)
        var frontier = listOf(rootPid)
        while (frontier.isNotEmpty()) {
            val next = ArrayList<Long>()
            for (parent in frontier) {
                for (info in byPpid[parent].orEmpty()) {
                    if (seen.add(info.ref.pid)) {
                        out.add(info.ref)
                        next.add(info.ref.pid)
                    }
                }
            }
            frontier = next
        }
        return out
    }

    private fun refAlive(ref: ProcRef): Boolean {
        val info = readStat(ref.pid) ?: return false
        return info.ref.startTime == ref.startTime &&
            info.state != "Z"
    }

    private fun processPid(proc: Process): Long {
        return try {
            val m = proc.javaClass.getMethod("pid")
            (m.invoke(proc) as Number).toLong()
        } catch (ignored: Throwable) {
            try {
                val f = proc.javaClass.getDeclaredField("pid")
                f.isAccessible = true
                (f.get(proc) as Number).toLong()
            } catch (ignored2: Throwable) {
                -1L
            }
        }
    }

    /** Kill [proc] and every known/discoverable
     *  descendant; returns the full victim set so the
     *  caller can wait until each is provably dead. */
    private fun killTree(
            proc: Process,
            known: Collection<ProcRef>): List<ProcRef> {
        val victims = LinkedHashMap<Long, ProcRef>()
        for (ref in known) victims[ref.pid] = ref
        val rootPid = processPid(proc)
        if (rootPid > 0) {
            for (ref in descendantRefs(rootPid)) {
                victims[ref.pid] = ref
            }
        }
        for (ref in victims.values.reversed()) {
            if (refAlive(ref)) {
                try {
                    ProcessBuilder(
                        "kill", "-9", ref.pid.toString())
                        .start()
                } catch (ignored: Throwable) {
                }
            }
        }
        try {
            proc.destroyForcibly()
        } catch (ignored: Throwable) {
        }
        return ArrayList(victims.values)
    }

    /** Never return while `su` or any known descendant
     *  is alive: keep killing until the whole visible
     *  process tree is provably dead. */
    private fun waitTreeDead(
            proc: Process, known: Collection<ProcRef>) {
        var victims: List<ProcRef> = ArrayList(known)
        var interrupted = false
        while (true) {
            if (!proc.isAlive &&
                    victims.none { refAlive(it) }) {
                break
            }
            victims = killTree(proc, victims)
            if (!proc.isAlive &&
                    victims.none { refAlive(it) }) {
                break
            }
            try {
                Thread.sleep(100L)
            } catch (ie: InterruptedException) {
                // Keep waiting for death; restore the
                // interrupt flag only once dead.
                interrupted = true
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt()
        }
    }

    private fun joinDrain(drain: Thread?) {
        try {
            drain?.join(500L)
        } catch (ie: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (ignored: Throwable) {
        }
    }

    /** Bounded `su -c sh <script>`; true only on a clean
     *  exit 0 within the timeout with no surviving
     *  descendant. The timeout caps execution: on expiry
     *  (or interrupt, or surviving descendants after a
     *  clean exit) the process tree is killed and waited
     *  dead before returning, under execLock. Output is
     *  drained (never logged: scripts can echo paths)
     *  and discarded. */
    private fun runSuScript(
            path: String, timeoutMs: Long): Boolean {
        synchronized(execLock) {
            return runSuScriptLocked(path, timeoutMs)
        }
    }

    private fun runSuScriptLocked(
            path: String, timeoutMs: Long): Boolean {
        var proc: Process? = null
        var drain: Thread? = null
        val known = LinkedHashMap<Long, ProcRef>()
        try {
            val p = ProcessBuilder(
                "su", "-c", "sh '" + path + "'")
                .redirectErrorStream(true)
                .start()
            proc = p
            val d = Thread({
                try {
                    val buf = ByteArray(4096)
                    val input = p.inputStream
                    while (input.read(buf) >= 0) {
                        // discard
                    }
                } catch (ignored: Throwable) {
                }
            }, "removed-features-drain")
            d.isDaemon = true
            d.start()
            drain = d
            val rootPid = processPid(p)
            val deadlineNs = System.nanoTime() +
                timeoutMs * 1000000L
            var timedOut = false
            var interrupted = false
            var scanned = false
            var lastScanNs = 0L
            while (p.isAlive) {
                val nowNs = System.nanoTime()
                // Snapshot descendants while `su` is alive:
                // after it exits they reparent and can no
                // longer be found by ppid links.
                if (rootPid > 0 && (!scanned ||
                        nowNs - lastScanNs >= 100000000L)) {
                    scanned = true
                    lastScanNs = nowNs
                    for (ref in descendantRefs(rootPid)) {
                        known[ref.pid] = ref
                    }
                }
                if (nowNs - deadlineNs >= 0L) {
                    timedOut = true
                    break
                }
                try {
                    Thread.sleep(50L)
                } catch (ie: InterruptedException) {
                    interrupted = true
                    timedOut = true
                    break
                }
            }
            if (p.isAlive && rootPid > 0) {
                for (ref in descendantRefs(rootPid)) {
                    known[ref.pid] = ref
                }
            }
            val exitCode = if (!timedOut && !p.isAlive) {
                try {
                    p.exitValue()
                } catch (ignored: Throwable) {
                    -1
                }
            } else {
                -1
            }
            val survivors = known.values.filter { refAlive(it) }
            if (p.isAlive || survivors.isNotEmpty()) {
                if (timedOut) {
                    logNamed(
                        "removed-features: orphan root " +
                            "teardown timed out " +
                            "(teardown-timeout); killing " +
                            "process tree and waiting until " +
                            "dead")
                } else if (survivors.isNotEmpty()) {
                    logNamed(
                        "removed-features: orphan root " +
                            "teardown left descendant " +
                            "processes " +
                            "(teardown-descendants-survived); " +
                            "killing process tree and " +
                            "waiting until dead")
                }
                waitTreeDead(p, known.values)
                if (interrupted) {
                    Thread.currentThread().interrupt()
                }
                joinDrain(drain)
                return false
            }
            joinDrain(drain)
            return exitCode == 0
        } catch (t: Throwable) {
            val p = proc
            if (p != null) {
                try {
                    waitTreeDead(p, known.values)
                } catch (ignored: Throwable) {
                }
            }
            joinDrain(drain)
            return false
        }
    }
}
