package com.ali.icyng

import java.io.File

/**
 * Loopback-to-Unix bind shim wiring (libicybindshim.so,
 * tools/native/icybindshim.c).
 *
 * The Aether/Psiphon binary and the Hysteria v1 client put
 * their internal SOCKS5 listener (and UDP-associate relay)
 * on loopback with no way to authenticate it from the app
 * side (Aether has no SOCKS auth option at all; Hysteria
 * v1's UDP relay latches the first sender). Instead of an
 * unauthenticated loopback listener behind the gateway, the
 * engine child process runs with ICY_UNIX_DIR pointing at
 * an app-private directory: libc callers (Aether) get this
 * shim LD_PRELOADed so loopback binds become Unix sockets
 * tcp-<port>.sock / udp-<port>.sock there, while the Go
 * binaries (Psiphon core, Hysteria v1 -- raw syscalls, NOT
 * effectively LD_PRELOAD-shimmed) bind the same Unix
 * sockets in-source via the unix-socks patches. Either way
 * the listeners are reachable only by this app's UID. The
 * gateway and the engine probes connect to those paths
 * directly; no TCP/UDP loopback listener exists to find
 * or ride.
 *
 * Fail-closed: [applyEnv] throws NR:bindshim-missing when
 * the shim library is absent/not executable or the socket
 * directory cannot be created or would exceed sun_path, so
 * an engine never starts with the old unauthenticated
 * loopback listener as a fallback.
 */
object BindShim {
    /** jniLibs name of the shim library. */
    const val LIBRARY: String = "libicybindshim.so"

    const val ENV_PRELOAD: String = "LD_PRELOAD"
    const val ENV_UNIX_DIR: String = "ICY_UNIX_DIR"

    /** Socket directory inside an engine state dir. Short on
     *  purpose: sun_path is 108 bytes including the NUL. */
    @JvmStatic
    fun unixDir(stateDir: File): File = File(stateDir, "ux")

    @JvmStatic
    fun tcpSocketPath(dir: File, port: Int): String =
        File(dir, "tcp-$port.sock").absolutePath

    @JvmStatic
    fun udpSocketPath(dir: File, port: Int): String =
        File(dir, "udp-$port.sock").absolutePath

    /** True when the shim can be preloaded on this ABI:
     *  present, a regular executable file, and a full ELF
     *  header check -- magic, EI_CLASS, EI_DATA (little
     *  endian on every shipped ABI), EI_VERSION, e_type
     *  ET_DYN, and e_machine matching os.arch (a wrong-ABI
     *  .so is executable-flagged yet fails to load, which
     *  must fail closed here as NR:bindshim-missing instead
     *  of at engine start). Unknown os.arch still gets the
     *  full structural check with a nonzero e_machine --
     *  canExecute alone never suffices. */
    @JvmStatic
    fun available(nativeLibDir: String?): Boolean {
        if (nativeLibDir.isNullOrEmpty()) return false
        val lib = File(nativeLibDir, LIBRARY)
        if (!lib.isFile || !lib.canExecute()) return false
        val expected = expectedElfForArch(
            System.getProperty("os.arch") ?: "")
        val head = ByteArray(20)
        val read = try {
            java.io.FileInputStream(lib).use { input ->
                var off = 0
                while (off < head.size) {
                    val n = input.read(head, off, head.size - off)
                    if (n < 0) break
                    off += n
                }
                off
            }
        } catch (e: Throwable) {
            return false
        }
        if (read < head.size) return false
        if (head[0].toInt() != 0x7f ||
            head[1].toInt() != 'E'.code ||
            head[2].toInt() != 'L'.code ||
            head[3].toInt() != 'F'.code) return false
        val elfClass = head[4].toInt() // 1=32-bit, 2=64-bit
        if (elfClass != 1 && elfClass != 2) return false
        if (head[5].toInt() != 1) return false // EI_DATA: LE
        if (head[6].toInt() != 1) return false // EI_VERSION
        // e_type/e_machine are little-endian (EI_DATA=1).
        val eType = (head[16].toInt() and 0xff) or
            ((head[17].toInt() and 0xff) shl 8)
        if (eType != 3) return false // ET_DYN (shared object)
        val machine = (head[18].toInt() and 0xff) or
            ((head[19].toInt() and 0xff) shl 8)
        if (machine == 0) return false // EM_NONE
        if (expected != null) {
            if (elfClass != expected.first) return false
            if (machine != expected.second) return false
        }
        return true
    }

    /** (ELF class, e_machine) for an os.arch value, or
     *  null when unknown: aarch64=183, ARM=40, x86_64=62,
     *  i386=3. Pure; mirrors Hysteria1Engine. */
    internal fun expectedElfForArch(arch: String): Pair<Int, Int>? {
        return when (arch.lowercase(java.util.Locale.ROOT)) {
            "aarch64", "arm64" -> Pair(2, 183)
            "arm", "armv7l", "armv7", "armhf" -> Pair(1, 40)
            "x86_64", "amd64" -> Pair(2, 62)
            "x86", "i386", "i486", "i586", "i686" -> Pair(1, 3)
            else -> null
        }
    }

    /** st_mode via Os.lstat reflection (no-follow), or -1. */
    @JvmStatic
    fun lstatMode(path: File): Int {
        return try {
            val osCls = Class.forName("android.system.Os")
            val st = osCls.getMethod("lstat", String::class.java)
                .invoke(null, path.absolutePath)
            st.javaClass.getField("st_mode").getInt(st)
        } catch (ignored: Throwable) {
            -1
        }
    }

    private fun isSymlinkMode(mode: Int): Boolean =
        (mode and 0xF000) == 0xA000 // S_IFMT / S_IFLNK

    private fun isDirMode(mode: Int): Boolean =
        (mode and 0xF000) == 0x4000 // S_IFMT / S_IFDIR

    /**
     * Create/restrict the socket directory and remove stale
     * socket files from a dead session. Returns the dir.
     * Throws IllegalStateException("NR:bindshim-missing...")
     * on any failure; callers must not start the engine.
     */
    @JvmStatic
    fun prepare(stateDir: File): File {
        val dir = unixDir(stateDir)
        // No-follow checks: a symlinked state dir leaf or
        // ux component could redirect the engine sockets
        // outside app-private storage. (Ancestors are not
        // rejected: Android itself symlinks /data/data.
        // The canonical-path check below pins ux inside
        // the canonical state dir.)
        val stateMode = lstatMode(stateDir)
        if (stateMode != -1 &&
            (isSymlinkMode(stateMode) || !isDirMode(stateMode))) {
            throw IllegalStateException(
                "NR:bindshim-missing: state dir is a symlink or not a directory")
        }
        val uxMode = lstatMode(dir)
        if (uxMode != -1 &&
            (isSymlinkMode(uxMode) || !isDirMode(uxMode))) {
            throw IllegalStateException(
                "NR:bindshim-missing: unix socket dir is a symlink or not a directory")
        }
        if (uxMode == -1 && !dir.mkdirs()) {
            throw IllegalStateException(
                "NR:bindshim-missing: cannot create unix socket dir")
        }
        val uxModeAfter = lstatMode(dir)
        if (uxModeAfter == -1 || isSymlinkMode(uxModeAfter) ||
            !isDirMode(uxModeAfter)) {
            throw IllegalStateException(
                "NR:bindshim-missing: unix socket dir is a symlink or not a directory")
        }
        val canonicalState = try {
            stateDir.canonicalPath
        } catch (e: Throwable) {
            throw IllegalStateException(
                "NR:bindshim-missing: cannot canonicalize state dir")
        }
        val canonicalUx = try {
            dir.canonicalPath
        } catch (e: Throwable) {
            throw IllegalStateException(
                "NR:bindshim-missing: cannot canonicalize unix socket dir")
        }
        if (canonicalUx != File(canonicalState, "ux").path) {
            throw IllegalStateException(
                "NR:bindshim-missing: unix socket dir escapes state dir")
        }
        dir.setReadable(false, false)
        dir.setWritable(false, false)
        dir.setExecutable(false, false)
        dir.setReadable(true, true)
        dir.setWritable(true, true)
        dir.setExecutable(true, true)
        // Verify, do not trust: the directory must measure
        // exactly 0700 via stat, or the engine does not start
        // (a group/world-accessible socket dir would expose
        // the unauthenticated engine listeners).
        if (dirMode(dir) != 0x1C0) { // 0700
            throw IllegalStateException(
                "NR:bindshim-missing: unix socket dir mode not 0700")
        }
        // Longest names the shim/gateway really create in
        // this dir: gw-<12>.sock (gateway datagram return
        // path) PLUS UnixSocket.connectDgram's EADDRINUSE
        // retry suffix ("-" + 16 hex = 17 chars, so
        // gw-<12>-<16 hex>.sock), and cli-<pid>-<16
        // hex>.sock (shim datagram return path, pid at
        // maximum width) -- all longer than tcp-65535.sock.
        val longest = listOf(
            File(dir, "gw-123456789012-0123456789abcdef.sock")
                .absolutePath,
            File(dir, "cli-4194304-0123456789abcdef.sock").absolutePath,
            File(dir, "tcp-65535.sock").absolutePath,
        ).maxByOrNull { it.toByteArray(Charsets.UTF_8).size } ?: ""
        if (longest.toByteArray(Charsets.UTF_8).size >
                UnixSocket.MAX_PATH_BYTES) {
            throw IllegalStateException(
                "NR:bindshim-missing: unix socket path too long")
        }
        cleanSockets(dir)
        return dir
    }

    /** Permission bits (st_mode & 0777) of [dir] via
     *  android.system.Os.stat reflection (pure-JVM compile
     *  has no android.jar), or -1 on any failure. */
    @JvmStatic
    fun dirMode(dir: File): Int {
        return try {
            val osCls = Class.forName("android.system.Os")
            val st = osCls.getMethod("stat", String::class.java)
                .invoke(null, dir.absolutePath)
            val mode = st.javaClass.getField("st_mode").getInt(st)
            mode and 0x1FF // 0777
        } catch (ignored: Throwable) {
            -1
        }
    }

    /** Remove shim/gateway socket files in [dir] (stale
     *  listeners of a dead session must never be dialed). */
    @JvmStatic
    fun cleanSockets(dir: File?) {
        if (dir == null) return
        val dirModeL = lstatMode(dir)
        if (dirModeL == -1 || isSymlinkMode(dirModeL) ||
            !isDirMode(dirModeL)) return
        val kids = dir.listFiles() ?: return
        for (f in kids) {
            val name = f.name
            if (name.endsWith(".sock") &&
                (name.startsWith("tcp-") || name.startsWith("udp-") ||
                    name.startsWith("cli-") || name.startsWith("gw-"))) {
                // No-follow: only unlink real socket files,
                // never follow a planted symlink.
                val mode = lstatMode(f)
                if (mode == -1 || isSymlinkMode(mode) ||
                    (mode and 0xF000) != 0xC000) continue
                try {
                    f.delete()
                } catch (ignored: Throwable) {
                }
            }
        }
    }

    /**
     * Put LD_PRELOAD + ICY_UNIX_DIR into an engine process
     * environment. [dir] must come from [prepare]. Throws
     * NR:bindshim-missing when the library is absent, so the
     * engine fails closed instead of binding loopback.
     */
    @JvmStatic
    fun applyEnv(env: MutableMap<String, String>,
                 nativeLibDir: String?, dir: File) {
        if (!available(nativeLibDir)) {
            throw IllegalStateException(
                "NR:bindshim-missing: $LIBRARY not executable or wrong ABI")
        }
        env[ENV_PRELOAD] = File(nativeLibDir, LIBRARY).absolutePath
        env[ENV_UNIX_DIR] = dir.absolutePath
    }
}
