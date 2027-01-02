package com.ali.icyng

import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/**
 * Client and server for filesystem Unix-domain sockets
 * (engine SOCKS listeners inside app-private storage).
 *
 * android.net.LocalSocket is reached by reflection on purpose:
 * EngineSocksGateway is compiled by the pure-JVM
 * test suite (tests/run-tests.sh PURE list) where android.jar is
 * absent, so a direct import would break that compilation. On
 * device (minSdk 29) LocalSocket/LocalSocketAddress are always
 * present; any reflection failure is an IOException, i.e.
 * fail-closed -- there is deliberately no TCP fallback.
 */
object UnixSocket {
    /** sun_path is 108 bytes including the NUL terminator. */
    const val MAX_PATH_BYTES = 107

    /** Chars connectDgram's EADDRINUSE retry adds to the
     *  own path: "-" + 16 hex. Path-length accounting
     *  (BindShim.prepare, connectDgram) must include it. */
    const val RETRY_SUFFIX_CHARS = 17

    class Conn internal constructor(
        val input: InputStream,
        val output: OutputStream,
        private val closer: () -> Unit,
        private val timeoutSetter: (Int) -> Unit,
        private val outputShutdown: () -> Unit,
    ) : Closeable {
        private val closed =
            java.util.concurrent.atomic.AtomicBoolean(false)
        fun setSoTimeout(ms: Int) = timeoutSetter(ms)
        fun shutdownOutput() = outputShutdown()
        /** Idempotent: only the first close reaches the fd. */
        override fun close() {
            if (closed.compareAndSet(false, true)) closer()
        }
    }

    private fun unwrap(e: Throwable): IOException {
        val cause = (e as? java.lang.reflect.InvocationTargetException)
            ?.targetException ?: e
        return cause as? IOException
            ?: IOException("unix socket unavailable: ${cause.message}", cause)
    }

    /** Connect to the filesystem socket at [path]. Throws
     *  IOException on any failure (missing socket, overlong
     *  path, no LocalSocket); never falls back to TCP. */
    @Throws(IOException::class)
    fun connect(path: String, timeoutMs: Int): Conn {
        if (timeoutMs <= 0) {
            throw IOException("unix socket timeout must be > 0")
        }
        if (path.isEmpty() ||
            path.toByteArray(Charsets.UTF_8).size > MAX_PATH_BYTES
        ) {
            throw IOException("unix socket path invalid or too long")
        }
        var sock: Any? = null
        try {
            val sockCls = Class.forName("android.net.LocalSocket")
            val addrCls = Class.forName("android.net.LocalSocketAddress")
            val nsCls = Class.forName(
                "android.net.LocalSocketAddress\$Namespace")
            @Suppress("UNCHECKED_CAST")
            val filesystem = java.lang.Enum.valueOf(
                nsCls as Class<out Enum<*>>, "FILESYSTEM")
            val addr = addrCls
                .getConstructor(String::class.java, nsCls)
                .newInstance(path, filesystem)
            sock = sockCls.getConstructor().newInstance()
            sockCls.getMethod("connect", addrCls, Int::class.javaPrimitiveType)
                .invoke(sock, addr, timeoutMs)
            val input = sockCls.getMethod("getInputStream")
                .invoke(sock) as InputStream
            val output = sockCls.getMethod("getOutputStream")
                .invoke(sock) as OutputStream
            val setTimeout = sockCls.getMethod(
                "setSoTimeout", Int::class.javaPrimitiveType)
            val shutdown = sockCls.getMethod("shutdownOutput")
            val close = sockCls.getMethod("close")
            val s = sock
            return Conn(
                input, output,
                closer = {
                    try { close.invoke(s) }
                    catch (e: Throwable) { throw unwrap(e) }
                },
                timeoutSetter = { ms ->
                    try { setTimeout.invoke(s, ms) }
                    catch (e: Throwable) { throw unwrap(e) }
                },
                outputShutdown = {
                    try { shutdown.invoke(s) }
                    catch (e: Throwable) { throw unwrap(e) }
                },
            )
        } catch (e: Throwable) {
            if (sock != null) {
                try {
                    sock.javaClass.getMethod("close").invoke(sock)
                } catch (ignored: Throwable) {
                }
            }
            throw unwrap(e)
        }
    }

    /** Listening filesystem Unix socket. accept() returns a
     *  [Conn]; close() closes the listener and removes the
     *  socket file. Reached by reflection for the same
     *  pure-JVM reason as [connect]; any failure is an
     *  IOException, fail-closed, with no TCP fallback. */
    class Server internal constructor(
        val path: String,
        private val acceptFn: () -> Conn,
        private val closer: () -> Unit,
    ) : Closeable {
        @Throws(IOException::class)
        fun accept(): Conn = acceptFn()
        override fun close() = closer()
    }

    private fun wrapLocalSocket(sock: Any): Conn {
      try {
        val sockCls = sock.javaClass
        val input = sockCls.getMethod("getInputStream")
            .invoke(sock) as InputStream
        val output = sockCls.getMethod("getOutputStream")
            .invoke(sock) as OutputStream
        val setTimeout = sockCls.getMethod(
            "setSoTimeout", Int::class.javaPrimitiveType)
        val shutdown = sockCls.getMethod("shutdownOutput")
        val close = sockCls.getMethod("close")
        return Conn(
            input, output,
            closer = {
                try { close.invoke(sock) }
                catch (e: Throwable) { throw unwrap(e) }
            },
            timeoutSetter = { ms ->
                try { setTimeout.invoke(sock, ms) }
                catch (e: Throwable) { throw unwrap(e) }
            },
            outputShutdown = {
                try { shutdown.invoke(sock) }
                catch (e: Throwable) { throw unwrap(e) }
            },
        )
      } catch (e: Throwable) {
        // Never leak the accepted fd when wrapping fails.
        try {
            sock.javaClass.getMethod("close").invoke(sock)
        } catch (ignored: Throwable) {
        }
        throw unwrap(e)
      }
    }

    /** (st_dev, st_ino) of [path] via Os.lstat reflection
     *  (no-follow: a symlink at [path] reports its own
     *  identity, never its target's), or null. Identity is
     *  the pair: inode numbers alone collide across
     *  filesystems. */
    private fun statIdentity(path: String): Pair<Long, Long>? {
        return try {
            val osCls = Class.forName("android.system.Os")
            val st = osCls.getMethod("lstat", String::class.java)
                .invoke(null, path)
            Pair(
                st.javaClass.getField("st_dev").getLong(st),
                st.javaClass.getField("st_ino").getLong(st),
            )
        } catch (ignored: Throwable) {
            null
        }
    }

    /** True when [e] (or its cause) is an ErrnoException
     *  with the given errno, reached by reflection. */
    private fun isErrno(e: Throwable, errno: Int): Boolean {
        var cur: Throwable? = e
        while (cur != null) {
            try {
                val f = cur.javaClass.getField("errno")
                if (f.getInt(cur) == errno) return true
            } catch (ignored: Throwable) {
            }
            cur = cur.cause
        }
        return false
    }

    /** True when [path] itself is a socket file (st_mode
     *  S_IFSOCK via lstat, no-follow: a symlink to a socket
     *  is not a socket file). */
    fun isSocketFile(path: String): Boolean {
        return try {
            val osCls = Class.forName("android.system.Os")
            val st = osCls.getMethod("lstat", String::class.java)
                .invoke(null, path)
            val mode = st.javaClass.getField("st_mode").getInt(st)
            (mode and 0xF000) == 0xC000 // S_IFMT / S_IFSOCK
        } catch (ignored: Throwable) {
            false
        }
    }

    private fun filesystemAddress(path: String): Any {
        val addrCls = Class.forName("android.net.LocalSocketAddress")
        val nsCls = Class.forName(
            "android.net.LocalSocketAddress\$Namespace")
        @Suppress("UNCHECKED_CAST")
        val filesystem = java.lang.Enum.valueOf(
            nsCls as Class<out Enum<*>>, "FILESYSTEM")
        return addrCls
            .getConstructor(String::class.java, nsCls)
            .newInstance(path, filesystem)
    }

    /** Bind and listen on the filesystem socket at [path]
     *  (0600). An existing file at [path] is never removed
     *  or stolen: the bind fails EADDRINUSE and the caller
     *  picks another name. A chmod failure is fail-closed.
     *  close() unlinks the socket file only when its inode
     *  still matches the bind-time inode, so a replacement
     *  file is never deleted. Throws IOException on any
     *  failure; never falls back to TCP. */
    @Throws(IOException::class)
    fun listen(path: String, backlog: Int = 64): Server {
        if (path.isEmpty() ||
            path.toByteArray(Charsets.UTF_8).size > MAX_PATH_BYTES
        ) {
            throw IOException("unix socket path invalid or too long")
        }
        var fd: Any? = null
        var server: Any? = null
        var boundIdentity: Pair<Long, Long>? = null
        try {
            val osCls = Class.forName("android.system.Os")
            val constCls = Class.forName("android.system.OsConstants")
            val afUnix = constCls.getField("AF_UNIX").getInt(null)
            val sockStream = constCls.getField("SOCK_STREAM").getInt(null)
            fd = osCls.getMethod(
                "socket", Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
            ).invoke(null, afUnix, sockStream, 0)
            // No pre-delete: EADDRINUSE surfaces to the caller.
            osCls.getMethod(
                "bind", fd.javaClass, java.net.SocketAddress::class.java,
            ).invoke(null, fd, filesystemAddress(path))
            boundIdentity = statIdentity(path)
            if (boundIdentity == null) {
                // Cannot prove which file we bound: fail
                // closed instead of listening on an
                // unverifiable socket file.
                throw IOException(
                    "unix socket post-bind stat failed")
            }
            // Restrict before listen: no window where the
            // socket accepts with default permissions, and a
            // chmod failure aborts instead of being ignored.
            // Identity is re-verified immediately before and
            // after chmod (chmod follows symlinks; the
            // residual swap window is same-UID inside the
            // 0700 socket dir).
            if (statIdentity(path) != boundIdentity ||
                !isSocketFile(path)) {
                throw IOException(
                    "unix socket path replaced after bind")
            }
            osCls.getMethod(
                "chmod", String::class.java,
                Int::class.javaPrimitiveType,
            ).invoke(null, path, 0x180) // 0600
            if (statIdentity(path) != boundIdentity) {
                // The path was swapped between bind and
                // chmod: the file now at [path] is not ours.
                throw IOException(
                    "unix socket path replaced after bind")
            }
            osCls.getMethod(
                "listen", fd.javaClass, Int::class.javaPrimitiveType,
            ).invoke(null, fd, backlog)
            val serverCls = Class.forName(
                "android.net.LocalServerSocket")
            server = serverCls
                .getConstructor(java.io.FileDescriptor::class.java)
                .newInstance(fd)
            val accept = serverCls.getMethod("accept")
            val close = serverCls.getMethod("close")
            val srv = server
            val identity = boundIdentity
            val closed = java.util.concurrent.atomic.AtomicBoolean(false)
            return Server(
                path,
                acceptFn = {
                    val accepted = try {
                        accept.invoke(srv)
                    } catch (e: Throwable) {
                        throw unwrap(e)
                    } ?: throw IOException("unix accept returned null")
                    // wrapLocalSocket closes the accepted fd
                    // itself if wrapping fails (no fd leak).
                    wrapLocalSocket(accepted)
                },
                closer = {
                    if (closed.compareAndSet(false, true)) {
                        try { close.invoke(srv) } catch (ignored: Throwable) {}
                        // Unlink only our own socket file: if
                        // the path was replaced, leave it alone.
                        if (identity != null && statIdentity(path) == identity) {
                            try { java.io.File(path).delete() }
                            catch (ignored: Throwable) {}
                        }
                    }
                },
            )
        } catch (e: Throwable) {
            if (server != null) {
                try {
                    server.javaClass.getMethod("close").invoke(server)
                } catch (ignored: Throwable) {
                }
            } else if (fd != null) {
                try {
                    Class.forName("android.system.Os")
                        .getMethod("close", fd.javaClass)
                        .invoke(null, fd)
                } catch (ignored: Throwable) {
                }
            }
            // Delete only the file we bound (inode match);
            // an EADDRINUSE victim file is never touched.
            if (boundIdentity != null && statIdentity(path) == boundIdentity) {
                try { java.io.File(path).delete() } catch (ignored: Throwable) {}
            }
            throw unwrap(e)
        }
    }

    /** True when a connect to [path] succeeds (probe only; the
     *  probe connection is closed immediately). */
    fun accepts(path: String?): Boolean = accepts(path, 1500)

    fun accepts(path: String?, timeoutMs: Int): Boolean {
        if (path.isNullOrEmpty() || timeoutMs <= 0) return false
        return try {
            connect(path, timeoutMs).use { true }
        } catch (e: Throwable) {
            false
        }
    }

    /**
     * Connected Unix datagram socket for the gateway UDP
     * relay: bound to [ownPath] (replies need a return path),
     * connected to the engine relay socket at [peerPath]
     * (udp-<port>.sock created by the bind shim). Datagram
     * boundaries are preserved per send/recv. Reached via
     * android.system.Os reflection for the same pure-JVM
     * reason as [connect]; any failure is an IOException,
     * fail-closed, with no UDP-loopback fallback.
     */
    class Dgram internal constructor(
        private val fd: Any,
        val ownPath: String,
        private val osCls: Class<*>,
        private val boundIdentity: Pair<Long, Long>,
    ) : Closeable {
        private val closed =
            java.util.concurrent.atomic.AtomicBoolean(false)
        /** Send one datagram to the connected peer.
         *  Os.sendto(FileDescriptor, ByteBuffer, int,
         *  SocketAddress) with a null address on the
         *  connected socket. */
        @Throws(IOException::class)
        fun send(data: ByteArray) {
            try {
                osCls.getMethod(
                    "sendto", fd.javaClass,
                    java.nio.ByteBuffer::class.java,
                    Int::class.javaPrimitiveType,
                    java.net.SocketAddress::class.java,
                ).invoke(null, fd,
                    java.nio.ByteBuffer.wrap(data), 0, null)
            } catch (e: Throwable) {
                throw unwrap(e)
            }
        }

        /** Receive one datagram into [buf]; returns its length.
         *  Blocks until a datagram arrives or [close] is
         *  called from another thread: close() shutdown()s
         *  the fd, and a 200ms SO_RCVTIMEO (set at connect
         *  time) bounds the wait even where shutdown alone
         *  would not wake a blocked recvfrom. */
        @Throws(IOException::class)
        fun recv(buf: ByteArray): Int {
            while (true) {
                if (closed.get()) {
                    throw IOException("unix dgram closed")
                }
                try {
                    val bb = java.nio.ByteBuffer.wrap(buf)
                    val n = osCls.getMethod(
                        "recvfrom", fd.javaClass,
                        java.nio.ByteBuffer::class.java,
                        Int::class.javaPrimitiveType,
                        java.net.SocketAddress::class.java,
                    ).invoke(null, fd, bb, 0, null) as Int
                    // Recheck after recv returns: a close()
                    // that raced the datagram must not hand
                    // data to a caller that already shut
                    // this socket down.
                    if (closed.get()) {
                        throw IOException("unix dgram closed")
                    }
                    return n
                } catch (e: Throwable) {
                    if (isErrno(e, 11)) { // EAGAIN: rcv timeout
                        if (closed.get()) {
                            throw IOException("unix dgram closed")
                        }
                        continue
                    }
                    throw unwrap(e)
                }
            }
        }

        /** Idempotent. shutdown() wakes a blocked recv();
         *  the socket file is unlinked only when its inode
         *  still matches the bind-time inode, so a
         *  replacement file is never deleted. */
        override fun close() {
            if (!closed.compareAndSet(false, true)) return
            try {
                val constCls = Class.forName(
                    "android.system.OsConstants")
                val shutRdwr = constCls.getField("SHUT_RDWR")
                    .getInt(null)
                osCls.getMethod(
                    "shutdown", fd.javaClass,
                    Int::class.javaPrimitiveType,
                ).invoke(null, fd, shutRdwr)
            } catch (ignored: Throwable) {
            }
            try {
                osCls.getMethod("close", fd.javaClass)
                    .invoke(null, fd)
            } catch (ignored: Throwable) {
            }
            if (statIdentity(ownPath) == boundIdentity) {
                try {
                    java.io.File(ownPath).delete()
                } catch (ignored: Throwable) {
                }
            }
        }
    }

    /** Bind [ownPath] (0600) and connect to [peerPath] as
     *  datagrams. An existing file at [ownPath] is never
     *  deleted or stolen: the bind fails EADDRINUSE and
     *  the caller retries with a fresh random name (the
     *  gateway already picks gw-<random>.sock). A chmod
     *  failure is fail-closed. Cleanup unlinks only the
     *  file this call bound (inode match). */
    @Throws(IOException::class)
    fun connectDgram(ownPath: String, peerPath: String): Dgram {
        // EADDRINUSE (a stale/planted file at ownPath) is
        // never resolved by deleting it: retry with a fresh
        // random suffix. The returned Dgram.ownPath is the
        // path actually bound. The gateway caller picks a
        // random gw-<token>.sock and does not retry itself.
        // The retry name is ownPath + "-" + 16 hex chars
        // (17 chars, fixed width) before ".sock": that full
        // length must fit sun_path up front, or a retry
        // would fail ENAMETOOLONG instead of rebinding.
        if (ownPath.toByteArray(Charsets.UTF_8).size +
                RETRY_SUFFIX_CHARS > MAX_PATH_BYTES
        ) {
            throw IOException(
                "unix dgram own path too long for retry name")
        }
        var candidate = ownPath
        var lastError: IOException? = null
        for (attempt in 0 until 8) {
            try {
                return connectDgramOnce(candidate, peerPath)
            } catch (e: IOException) {
                if (!isErrno(e, 98)) throw e // EADDRINUSE only
                lastError = e
                val suffix = java.security.SecureRandom()
                    .nextLong().toULong().toString(16)
                    .padStart(16, '0')
                candidate = ownPath.removeSuffix(".sock") +
                    "-" + suffix + ".sock"
            }
        }
        throw lastError
            ?: IOException("unix dgram bind failed")
    }

    @Throws(IOException::class)
    private fun connectDgramOnce(
        ownPath: String, peerPath: String): Dgram {
        for (path in listOf(ownPath, peerPath)) {
            if (path.isEmpty() ||
                path.toByteArray(Charsets.UTF_8).size > MAX_PATH_BYTES
            ) {
                throw IOException("unix socket path invalid or too long")
            }
        }
        var fd: Any? = null
        var boundIdentity: Pair<Long, Long>? = null
        try {
            val osCls = Class.forName("android.system.Os")
            val constCls = Class.forName("android.system.OsConstants")
            val afUnix = constCls.getField("AF_UNIX").getInt(null)
            val sockDgram = constCls.getField("SOCK_DGRAM").getInt(null)
            val addrCls = Class.forName("android.net.LocalSocketAddress")
            val nsCls = Class.forName(
                "android.net.LocalSocketAddress\$Namespace")
            @Suppress("UNCHECKED_CAST")
            val filesystem = java.lang.Enum.valueOf(
                nsCls as Class<out Enum<*>>, "FILESYSTEM")
            fun addr(path: String): Any = addrCls
                .getConstructor(String::class.java, nsCls)
                .newInstance(path, filesystem)
            fd = osCls.getMethod(
                "socket", Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
            ).invoke(null, afUnix, sockDgram, 0)
            // No pre-delete: EADDRINUSE surfaces to the
            // caller, which retries a fresh random name.
            osCls.getMethod(
                "bind", fd.javaClass, java.net.SocketAddress::class.java,
            ).invoke(null, fd, addr(ownPath))
            boundIdentity = statIdentity(ownPath)
            if (boundIdentity == null) {
                throw IOException(
                    "unix dgram post-bind stat failed")
            }
            if (statIdentity(ownPath) != boundIdentity ||
                !isSocketFile(ownPath)) {
                throw IOException(
                    "unix dgram path replaced after bind")
            }
            osCls.getMethod(
                "chmod", String::class.java,
                Int::class.javaPrimitiveType,
            ).invoke(null, ownPath, 0x180) // 0600, fail-closed
            if (statIdentity(ownPath) != boundIdentity) {
                throw IOException(
                    "unix dgram path replaced after bind")
            }
            // Bound the recv wait so close() always wakes a
            // blocked recv() (see Dgram.recv). Fail-closed:
            // without SO_RCVTIMEO a blocked recv could hang
            // past close() where shutdown alone does not
            // wake it, so a setsockopt failure aborts.
            val solSocket = constCls.getField("SOL_SOCKET")
                .getInt(null)
            val soRcvTimeo = constCls.getField("SO_RCVTIMEO")
                .getInt(null)
            val timevalCls = Class.forName(
                "android.system.StructTimeval")
            val timeval = timevalCls.getConstructor(
                Long::class.javaPrimitiveType,
                Long::class.javaPrimitiveType,
            ).newInstance(0L, 200_000L)
            osCls.getMethod(
                "setsockoptTimeval", fd.javaClass,
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType, timevalCls,
            ).invoke(null, fd, solSocket, soRcvTimeo, timeval)
            osCls.getMethod(
                "connect", fd.javaClass,
                java.net.SocketAddress::class.java,
            ).invoke(null, fd, addr(peerPath))
            return Dgram(fd, ownPath, osCls, boundIdentity!!)
        } catch (e: Throwable) {
            if (fd != null) {
                try {
                    Class.forName("android.system.Os")
                        .getMethod("close", fd.javaClass)
                        .invoke(null, fd)
                } catch (ignored: Throwable) {
                }
            }
            // Delete only the file we bound (inode match);
            // an EADDRINUSE victim file is never touched.
            if (statIdentity(ownPath) == boundIdentity) {
                try {
                    java.io.File(ownPath).delete()
                } catch (ignored: Throwable) {
                }
            }
            throw unwrap(e)
        }
    }
}
