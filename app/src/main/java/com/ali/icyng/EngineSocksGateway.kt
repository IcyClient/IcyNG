package com.ali.icyng

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketAddress
import java.security.MessageDigest
import java.util.Collections
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit

/**
 * Authenticated loopback SOCKS5 gateway in front of an engine
 * SOCKS listener. Every engine listener now lives on a Unix
 * socket in app-private storage, reachable only by this
 * app's UID: Tor natively (SOCKSPort unix:<private path>),
 * Aether/Psiphon and Hysteria v1 via the bind shim
 * (libicybindshim.so, BindShim) which converts their
 * loopback binds to tcp-<port>.sock / udp-<port>.sock. No
 * unauthenticated TCP/UDP loopback engine listener exists
 * anymore; Hysteria v1 additionally requires per-session
 * RFC 1929 credentials on its own listener, which only this
 * gateway holds ([upstreamUser]/[upstreamPass]).
 *
 * The Xray hop never dials the engine listener directly: it
 * dials this gateway with the session loopback credentials
 * (RFC 1929 username/password, constant-time compare), and
 * the gateway forwards CONNECT / UDP ASSOCIATE to the
 * engine's Unix socket. UDP ASSOCIATE is relayed only when
 * [unixDir] is given (Aether/Hysteria: datagrams ride a
 * connected Unix datagram socket to the engine relay's
 * udp-<port>.sock, never real loopback UDP); Tor has no UDP
 * associate, so it is refused fail-closed (reply 0x07),
 * never faked. The TCP-upstream constructor remains only
 * for the pure-JVM guard tests; the app wiring constructs
 * Unix upstreams exclusively.
 *
 * Fail-closed rules:
 *  - loopback bind only, ephemeral port;
 *  - username/password auth is mandatory: a greeting that does not
 *    offer method 0x02, or wrong credentials, is rejected;
 *  - CONNECT and UDP ASSOCIATE are relayed; BIND is refused;
 *    the UDP association is bound to its TCP control
 *    connection and pinned to its first source address;
 *    fix6 M5 narrows the first-sender race: pinning only
 *    accepts a loopback sender with a well-formed SOCKS
 *    UDP header (RSV=0, FRAG=0, valid ATYP/address/port,
 *    non-empty payload) arriving within a short window
 *    after ASSOCIATE, and a pinned association never
 *    re-pins. ACCEPTED RESIDUAL, explicitly: UDP on
 *    loopback is unauthenticated, so a local app that
 *    finds the ephemeral relay port and races a valid
 *    header inside that window can still pin first --
 *    the window/shape/loopback checks shrink the race,
 *    they do not authenticate UDP. Relay sockets close
 *    on stop/disconnect;
 *  - handshake reads are time-bounded so a stalled client cannot pin
 *    a thread forever.
 */
class EngineSocksGateway(
    private val targetPort: Int,
    private val user: String,
    private val pass: String,
    private val targetUnixPath: String? = null,
    private val upstreamUser: String? = null,
    private val upstreamPass: String? = null,
    private val unixDir: String? = null,
) {
    /** Unix-socket upstream (Tor): no TCP engine port, no UDP. */
    constructor(targetUnixPath: String, user: String, pass: String) :
        this(0, user, pass, targetUnixPath)

    /** Unix-socket upstream behind the bind shim
     *  (Aether/Psiphon, Hysteria v1): UDP ASSOCIATE relayed
     *  over Unix datagrams in [unixDir]; [upstreamUser]/
     *  [upstreamPass] are the engine listener's own
     *  per-session credentials when it requires auth
     *  (Hysteria v1), null when the Unix socket is the whole
     *  boundary (Aether). */
    constructor(targetUnixPath: String, user: String, pass: String,
                unixDir: String, upstreamUser: String? = null,
                upstreamPass: String? = null) :
        this(0, user, pass, targetUnixPath, upstreamUser,
            upstreamPass, unixDir)
    private var server: ServerSocket? = null
    @Volatile private var running = false
    private val active: MutableSet<java.io.Closeable> =
        Collections.synchronizedSet(HashSet())
    private val udpSockets: MutableSet<DatagramSocket> =
        Collections.synchronizedSet(HashSet())
    // vc316 GATEWAY-HARDEN: pre-auth concurrency cap; the
    // auth-failure delay must not hold a pre-auth slot.
    private val preAuth = Semaphore(32)

    /** Bound gateway port, or -1 before [start]. */
    @Volatile var port: Int = -1
        private set

    /** Idempotent (vc308 QA): a second start returns the
     *  existing port instead of leaking the first listener. */
    @Throws(IOException::class)
    @Synchronized fun start(): Int = start(emptySet())
    /** Avoid-port overload (vc312): never bind the engine port
     *  itself or a caller-reserved port; retry allocation. */
    @Throws(IOException::class)
    @Synchronized fun start(avoid:Set<Int>): Int {
        server?.let{return it.localPort}
        require(
            if (targetUnixPath != null) targetUnixPath.isNotEmpty()
            else targetPort in 1..65535
        ) { "engine endpoint invalid" }
        require(user.isNotEmpty() && pass.isNotEmpty()) {
            "gateway credentials required"
        }
        // fix7 N8: RFC 1929 length fields are one byte;
        // the gateway's OWN credential over 255 UTF-8
        // bytes could never be presented by a client
        // (and a truncating client would authenticate as
        // a different credential). Reject by name at
        // start, like the upstream credential (fix6 L6).
        require(user.toByteArray(Charsets.UTF_8).size in 1..255 &&
            pass.toByteArray(Charsets.UTF_8).size in 1..255) {
            "gateway credentials too long"
        }
        require((upstreamUser == null) == (upstreamPass == null) &&
            (upstreamUser == null ||
                (upstreamUser.isNotEmpty() &&
                    upstreamPass!!.isNotEmpty()))) {
            "upstream credentials incomplete"
        }
        // fix6 L6: RFC 1929 length fields are one byte;
        // a >255-byte upstream credential would truncate
        // in toByte() and authenticate as a different
        // (wrong) credential instead of failing here.
        require(upstreamUser == null ||
            (upstreamUser.toByteArray(Charsets.UTF_8).size in 1..255 &&
                upstreamPass!!.toByteArray(Charsets.UTF_8).size in 1..255)) {
            "upstream credentials too long"
        }
        require(unixDir == null || targetUnixPath != null) {
            "unixDir requires a unix upstream"
        }
        var bound: ServerSocket? = null
        for (attempt in 0 until 32) {
            val cand = ServerSocket()
            cand.reuseAddress = false
            cand.bind(java.net.InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 64)
            if ((targetPort > 0 && cand.localPort == targetPort) ||
                avoid.contains(cand.localPort)) {
                cand.close(); continue
            }
            bound = cand; break
        }
        val s = bound ?: throw IOException("gateway port allocation failed")
        server = s
        port = s.localPort
        running = true
        val t = Thread({ acceptLoop(s) }, "engine-gateway-accept")
        t.isDaemon = true
        t.start()
        return s.localPort
    }

    fun isAlive(): Boolean = running && server != null && !(server)!!.isClosed

    @Synchronized fun stop() {
        running = false
        try { server?.close() } catch (ignored: IOException) {}
        server = null
        port = -1
        synchronized(active) {
            for (sock in ArrayList(active)) {
                try { sock.close() } catch (ignored: IOException) {}
            }
            active.clear()
        }
        synchronized(udpSockets) {
            for (sock in ArrayList(udpSockets)) {
                try { sock.close() } catch (ignored: IOException) {}
            }
            udpSockets.clear()
        }
    }

    private fun acceptLoop(s: ServerSocket) {
        while (running && server === s) {
            val client = try {
                s.accept()
            } catch (e: IOException) {
                return // listener closed by stop()
            }
            // v2.96: bounded concurrency; excess fails
            // closed. fix6 L6: cap check + add are atomic
            // under the active lock (the old check-then-add
            // raced concurrent accepts past the cap).
            val admitted = synchronized(active) {
                if (active.size >= MAX_CONNECTIONS) {
                    false
                } else {
                    active.add(client)
                    true
                }
            }
            if (!admitted) {
                try { client.close() } catch (ignored: IOException) {}
                continue
            }
            val t = Thread({ handle(client) }, "icyng-engine-gateway-conn")
            t.isDaemon = true
            t.start()
        }
    }

    private fun handle(client: Socket) {
        var upstream: java.io.Closeable? = null
        var relay: java.io.Closeable? = null
        try {
            // fix7 N7: ONE absolute client handshake
            // deadline (pre-auth wait + greeting + auth +
            // CONNECT head/address), re-armed before every
            // client read like the upstream side. The old
            // per-read soTimeout let a pre-auth slow-loris
            // trickling one byte per timeout window pin a
            // pre-auth slot/thread indefinitely.
            val deadline = System.currentTimeMillis() +
                TOTAL_HANDSHAKE_TIMEOUT_MS
            val clientDeadlineMs = deadline
            fun armClient() {
                val left = clientDeadlineMs -
                    System.currentTimeMillis()
                client.soTimeout =
                    if (left < 1) 1 else left.toInt()
            }
            armClient()
            val cin = client.getInputStream()
            val cout = client.getOutputStream()
            // Bounded wait, not instant reject: a legitimate
            // client arriving during a pre-auth burst must not
            // be closed before its greeting is even read. The
            // cap still bounds concurrent authentication and
            // the wait is fail-closed after the handshake budget.
            val waitMs = clientDeadlineMs -
                System.currentTimeMillis()
            val acquired = if (waitMs <= 0) false else try {
                preAuth.tryAcquire(
                    waitMs,
                    TimeUnit.MILLISECONDS,
                )
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt(); false
            }
            if (!acquired) return
            var preAuthHeld = true
            fun releasePreAuth() {
                if (preAuthHeld) { preAuthHeld = false; preAuth.release() }
            }
            val authed = try {
                authenticate(cin, cout, deadline, { armClient() }) {
                    releasePreAuth()
                }
            } finally { releasePreAuth() }
            if (!authed) return
            // CONNECT request: VER CMD RSV ATYP DST.ADDR DST.PORT
            val head = readFully(cin, 4) { armClient() }
                ?: return
            if (head[0].toInt() != 5 || head[2].toInt() != 0) return
            val cmd = head[1].toInt() and 0xff
            val atyp = head[3].toInt() and 0xff
            val addr = readAddress(cin, atyp) { armClient() }
            if (addr == null) {
                reply(cout, 0x08) // address type not supported
                return
            }
            if (cmd != 1 && cmd != 3) {
                // BIND refused; CONNECT + UDP ASSOCIATE relayed.
                reply(cout, 0x07) // command not supported
                return
            }
            if (cmd == 3 && targetUnixPath != null && unixDir == null) {
                // This upstream has no UDP ASSOCIATE; refuse
                // fail-closed instead of faking a relay.
                // Shimmed engines (unixDir given) relay UDP
                // over Unix datagrams instead.
                reply(cout, 0x07) // command not supported
                return
            }
            val uin: InputStream
            val uout: OutputStream
            val setUpTimeout: (Int) -> Unit
            val shutdownUp: () -> Unit
            if (targetUnixPath != null) {
                val conn = UnixSocket.connect(
                    targetUnixPath, TOTAL_HANDSHAKE_TIMEOUT_MS)
                upstream = conn
                active.add(conn)
                conn.setSoTimeout(TOTAL_HANDSHAKE_TIMEOUT_MS)
                uin = conn.input
                uout = conn.output
                setUpTimeout = { ms -> conn.setSoTimeout(ms) }
                shutdownUp = { conn.shutdownOutput() }
            } else {
                val tcp = Socket()
                upstream = tcp
                active.add(tcp)
                tcp.connect(
                    java.net.InetSocketAddress("127.0.0.1", targetPort),
                    TOTAL_HANDSHAKE_TIMEOUT_MS,
                )
                tcp.soTimeout = TOTAL_HANDSHAKE_TIMEOUT_MS
                uin = tcp.getInputStream()
                uout = tcp.getOutputStream()
                setUpTimeout = { ms -> tcp.soTimeout = ms }
                shutdownUp = { tcp.shutdownOutput() }
            }
            // vc31300 QA: 5s is the whole upstream handshake
            // budget, not per-read (greeting+reply could hold
            // a slot ~15s).
            // upstream shares the one absolute deadline
            fun armHs() {
                val left = deadline - System.currentTimeMillis()
                setUpTimeout(if (left < 1) 1 else left.toInt())
            }
            // Engine listener greeting: method 0x02 with the
            // per-session credentials when the engine requires
            // auth (Hysteria v1), else 0x00 on the private
            // Unix socket (Aether). Never offer no-auth to
            // an auth-requiring engine, never fall back.
            if (upstreamUser != null) {
                uout.write(byteArrayOf(5, 1, 0x02))
                uout.flush()
                armHs(); val greet = readFully(uin, 2, deadline, setUpTimeout)
                if (greet == null || greet[0].toInt() != 5 ||
                    greet[1].toInt() != 0x02
                ) {
                    reply(cout, 0x01)
                    return
                }
                val ub = upstreamUser.toByteArray(Charsets.UTF_8)
                val pb = upstreamPass!!.toByteArray(Charsets.UTF_8)
                uout.write(byteArrayOf(1, ub.size.toByte()))
                uout.write(ub)
                uout.write(byteArrayOf(pb.size.toByte()))
                uout.write(pb)
                uout.flush()
                armHs(); val authResp = readFully(uin, 2, deadline, setUpTimeout)
                if (authResp == null || authResp[0].toInt() != 1 ||
                    authResp[1].toInt() != 0
                ) {
                    reply(cout, 0x01)
                    return
                }
            } else {
                uout.write(byteArrayOf(5, 1, 0))
                uout.flush()
                armHs(); val greet = readFully(uin, 2, deadline, setUpTimeout)
                if (greet == null || greet[0].toInt() != 5 ||
                    greet[1].toInt() != 0
                ) {
                    reply(cout, 0x01)
                    return
                }
            }
            // Forward the client's actual CMD (CONNECT=1 or
            // UDP ASSOCIATE=3); hardcoding CONNECT made the
            // upstream reply bind port 0 and UDP always fail.
            uout.write(byteArrayOf(5, cmd.toByte(), 0, atyp.toByte()))
            uout.write(addr)
            uout.flush()
            armHs(); val respHead = readFully(uin, 4, deadline, setUpTimeout)
            if (respHead == null || respHead[0].toInt() != 5 || respHead[2].toInt() != 0) {
                reply(cout, 0x01)
                return
            }
            armHs(); val respAddr = readAddress(
                uin, respHead[3].toInt() and 0xff) { armHs() }
            if (respAddr == null) {
                reply(cout, 0x01)
                return
            }
            if ((respHead[1].toInt() and 0xff) != 0) {
                cout.write(respHead); cout.write(respAddr); cout.flush()
                return
            }
            if (cmd == 3) {
                relay = if (unixDir != null) {
                    relayUdpUnix(client, cin, cout, respHead, respAddr)
                } else {
                    relayUdp(client, cin, cout, respHead, respAddr)
                }
                return
            }
            // Relay the engine's reply verbatim.
            cout.write(respHead)
            cout.write(respAddr)
            cout.flush()
            client.soTimeout = 0
            setUpTimeout(0)
            pumpBoth(client, uin, uout, shutdownUp)
        } catch (ignored: IOException) {
            // Client or engine went away; fail closed by closing.
        } finally {
            if (relay != null) {
                if (relay is DatagramSocket) udpSockets.remove(relay)
                try { relay.close() } catch (ignored: IOException) {}
            }
            active.remove(client)
            try { client.close() } catch (ignored: IOException) {}
            if (upstream != null) {
                active.remove(upstream)
                try { upstream.close() } catch (ignored: IOException) {}
            }
        }
    }

    /** UDP ASSOCIATE relay for shimmed engines: the engine
     *  reply bind port names its Unix datagram relay socket
     *  udp-<port>.sock in [unixDir]; datagrams ride a
     *  connected Unix datagram socket, never real loopback
     *  UDP. The client-facing side is the same pinned
     *  loopback relay socket as [relayUdp]. Returns a
     *  Closeable closing both sockets, or null on a
     *  malformed/missing relay endpoint (fail reply sent). */
    private fun relayUdpUnix(client: Socket, cin: InputStream,
            cout: OutputStream, respHead: ByteArray,
            respAddr: ByteArray): java.io.Closeable? {
        if (respAddr.size < 2) { reply(cout, 0x01); return null }
        val bindPort = ((respAddr[respAddr.size - 2].toInt() and 0xff) shl 8) or
            (respAddr[respAddr.size - 1].toInt() and 0xff)
        // fix6 L6: synthetic bind-port range validation.
        // The reply port only names udp-<port>.sock; engine
        // session ports are allocated >1024, so a reply
        // naming a privileged/low port is malformed and
        // must not be trusted as a socket filename.
        if (bindPort !in 1024..65535) {
            reply(cout, 0x01); return null
        }
        val dir = java.io.File(unixDir!!)
        val peerPath = BindShim.udpSocketPath(dir, bindPort)
        // fix6 L6: no symlink-following File.exists trust:
        // the peer must be a real socket file, not a
        // symlink planted in the socket dir.
        val peerOk = try {
            java.io.File(peerPath).canonicalFile ==
                java.io.File(peerPath).absoluteFile &&
                UnixSocket.isSocketFile(peerPath)
        } catch (e: Throwable) {
            false
        }
        if (!peerOk) {
            // Engine reply names a relay the shim did not
            // create: fail closed, never dial real UDP.
            reply(cout, 0x01); return null
        }
        val ownPath = java.io.File(dir,
            "gw-" + randomToken().substring(0, 12) + ".sock")
            .absolutePath
        // fix6 L5: every setup step after the first socket
        // exists is inside one cleanup scope -- a throw
        // from DatagramSocket/reply/thread-start closes
        // BOTH sockets instead of leaking the Unix dgram
        // (and its gw-*.sock file) or the relay.
        var dgram: UnixSocket.Dgram? = null
        var relay: DatagramSocket? = null
        val clientAddr =
            java.util.concurrent.atomic.AtomicReference<SocketAddress?>(null)
        var associateStartMs = System.nanoTime() / 1000000L
        try {
            val dg = UnixSocket.connectDgram(ownPath, peerPath)
            dgram = dg
            val rl = DatagramSocket(
                0, InetAddress.getByName("127.0.0.1"))
            relay = rl
            udpSockets.add(rl)
            val lp = rl.localPort
            cout.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1,
                (lp shr 8).toByte(), lp.toByte()))
            cout.flush()
            associateStartMs = System.nanoTime() / 1000000L
            client.soTimeout = 0
            val toClient = Thread({
                val buf = ByteArray(65535)
                while (!rl.isClosed) {
                    try {
                        val n = dg.recv(buf)
                        if (n < 0) break
                        val data = buf.copyOfRange(0, n)
                        clientAddr.get()?.let {
                            rl.send(DatagramPacket(
                                data, data.size, it))
                        }
                    } catch (ignored: IOException) { break }
                }
            }, "icyng-engine-gateway-udp-unix-in")
            toClient.isDaemon = true; toClient.start()
            val fromClient = Thread({
                val buf = ByteArray(65535)
                while (!rl.isClosed) {
                    try {
                        val pkt = DatagramPacket(buf, buf.size)
                        rl.receive(pkt)
                        val data = pkt.data.copyOfRange(
                            pkt.offset, pkt.offset + pkt.length)
                        val pinned = clientAddr.get()
                        if (pinned != null) {
                            if (pkt.socketAddress == pinned &&
                                    validSocksUdpHeader(data)) {
                                dg.send(data)
                            }
                            // else foreign/invalid: drop,
                            // never re-pin (fix6 M5).
                        } else if (udpPinAllowed(
                                false,
                                System.nanoTime() / 1000000L -
                                    associateStartMs,
                                pkt.address?.isLoopbackAddress
                                    == true,
                                data) &&
                                clientAddr.compareAndSet(
                                    null, pkt.socketAddress)) {
                            dg.send(data)
                        }
                        // else: outside pin window / non-
                        // loopback / malformed header: drop.
                    } catch (ignored: IOException) { break }
                }
            }, "icyng-engine-gateway-udp-unix-out")
            fromClient.isDaemon = true; fromClient.start()
        } catch (e: Throwable) {
            relay?.let {
                udpSockets.remove(it)
                try { it.close() } catch (ignored: IOException) {}
            }
            try { dgram?.close() } catch (ignored: IOException) {}
            reply(cout, 0x01)
            return null
        }
        val rl = relay!!
        val dg = dgram!!
        try {
            val b = ByteArray(4096)
            while (cin.read(b) >= 0) { }
        } catch (ignored: IOException) { }
        return java.io.Closeable {
            udpSockets.remove(rl)
            try { rl.close() } catch (ignored: IOException) {}
            try { dg.close() } catch (ignored: IOException) {}
        }
    }

    /** UDP ASSOCIATE relay (vc308 QA): datagrams go to the
     *  upstream bind endpoint from its reply; association
     *  lives as long as the TCP control connection. Returns
     *  the relay socket for finally-close, or null on a
     *  malformed bind endpoint (fail reply already sent). */
    private fun relayUdp(client: Socket, cin: InputStream,
            cout: OutputStream, respHead: ByteArray,
            respAddr: ByteArray): DatagramSocket? {
        val atyp = respHead[3].toInt() and 0xff
        if (respAddr.size < 2) { reply(cout, 0x01); return null }
        val bindPort = ((respAddr[respAddr.size - 2].toInt() and 0xff) shl 8) or
            (respAddr[respAddr.size - 1].toInt() and 0xff)
        if (atyp != 1 && atyp != 4) {
            reply(cout, 0x01); return null
        }
        val bindAddr: InetAddress? = try {
            when (atyp) {
                1 -> if (respAddr.size >= 6)
                    InetAddress.getByAddress(respAddr.copyOfRange(0, 4))
                    else null
                4 -> if (respAddr.size >= 18)
                    InetAddress.getByAddress(respAddr.copyOfRange(0, 16))
                    else null
                else -> null
            }
        } catch (e: Exception) { null }
        if (bindAddr == null || bindPort !in 1024..65535) {
            reply(cout, 0x01); return null
        }
        // The engine is a loopback child process: a non-loopback
        // UDP bind endpoint in its reply would turn this relay
        // into an open UDP forwarder to that host. Fail closed.
        if (!bindAddr.isLoopbackAddress && !bindAddr.isAnyLocalAddress) {
            reply(cout, 0x01); return null
        }
        val effectiveBind = if (bindAddr.isAnyLocalAddress)
            InetAddress.getByName("127.0.0.1") else bindAddr
        // fix6 L5: setup cleanup scope (see relayUdpUnix).
        var relay: DatagramSocket? = null
        val clientAddr =
            java.util.concurrent.atomic.AtomicReference<SocketAddress?>(null)
        var associateStartMs = System.nanoTime() / 1000000L
        try {
            val rl = DatagramSocket(
                0, InetAddress.getByName("127.0.0.1"))
            relay = rl
            udpSockets.add(rl)
            val lp = rl.localPort
            cout.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1,
                (lp shr 8).toByte(), lp.toByte()))
            cout.flush()
            associateStartMs = System.nanoTime() / 1000000L
            client.soTimeout = 0
            val t = Thread({
                val buf = ByteArray(65535)
                while (!rl.isClosed) {
                    try {
                        val pkt = DatagramPacket(buf, buf.size)
                        rl.receive(pkt)
                        val data = pkt.data.copyOfRange(
                            pkt.offset, pkt.offset + pkt.length)
                        if (pkt.socketAddress ==
                                InetSocketAddress(
                                    effectiveBind, bindPort)) {
                            clientAddr.get()?.let {
                                rl.send(DatagramPacket(
                                    data, data.size, it))
                            }
                        } else {
                            val pinned = clientAddr.get()
                            if (pinned != null) {
                                if (pkt.socketAddress == pinned &&
                                        validSocksUdpHeader(data)) {
                                    rl.send(DatagramPacket(
                                        data, data.size,
                                        effectiveBind, bindPort))
                                }
                                // else foreign/invalid: drop,
                                // never re-pin (fix6 M5).
                            } else if (udpPinAllowed(
                                    false,
                                    System.nanoTime() / 1000000L -
                                        associateStartMs,
                                    pkt.address
                                        ?.isLoopbackAddress == true,
                                    data) &&
                                    clientAddr.compareAndSet(
                                        null, pkt.socketAddress)) {
                                rl.send(DatagramPacket(
                                    data, data.size,
                                    effectiveBind, bindPort))
                            }
                        }
                    } catch (ignored: IOException) { break }
                }
            }, "icyng-engine-gateway-udp")
            t.isDaemon = true; t.start()
        } catch (e: Throwable) {
            relay?.let {
                udpSockets.remove(it)
                try { it.close() } catch (ignored: IOException) {}
            }
            reply(cout, 0x01)
            return null
        }
        try {
            val b = ByteArray(4096)
            while (cin.read(b) >= 0) { }
        } catch (ignored: IOException) { }
        return relay
    }

    /** SOCKS5 greeting + RFC 1929 auth. True only on exact creds. */
    private fun authenticate(cin: InputStream, cout: OutputStream, deadline: Long, arm: () -> Unit = {}, onAuthDone: () -> Unit = {}): Boolean {
        val remain = handshakeRemainingMs(deadline, System.currentTimeMillis())
        if (remain <= 0) return false
        // fix7 N7: [arm] re-arms the absolute client
        // deadline before every read (see handle).
        val head = readFully(cin, 2, arm) ?: return false
        if (head[0].toInt() != 5) return false
        val nMethods = head[1].toInt() and 0xff
        if (nMethods == 0) return false
        val methods = readFully(cin, nMethods, arm) ?: return false
        if (!methods.contains(0x02.toByte())) {
            cout.write(byteArrayOf(5, 0xff.toByte()))
            cout.flush()
            return false
        }
        cout.write(byteArrayOf(5, 0x02))
        cout.flush()
        val authHead = readFully(cin, 2, arm) ?: return false
        if (authHead[0].toInt() != 1) return false
        val ulen = authHead[1].toInt() and 0xff
        val uname = readFully(cin, ulen, arm) ?: return false
        val plenByte = readFully(cin, 1, arm) ?: return false
        val plen = plenByte[0].toInt() and 0xff
        val passwd = readFully(cin, plen, arm) ?: return false
        // fix6 L6: evaluate BOTH compares before combining
        // (&& short-circuit skipped the password compare
        // on a wrong user, a timing oracle for which half
        // was wrong). MessageDigest.isEqual is the
        // constant-time compare for each half.
        val userOk = MessageDigest.isEqual(
            uname, user.toByteArray(Charsets.UTF_8),
        )
        val passOk = MessageDigest.isEqual(
            passwd, pass.toByteArray(Charsets.UTF_8),
        )
        val ok = userOk && passOk
        if (!ok) {
            // vc316: release pre-auth slot before the delay so
            // credential guessing cannot starve legitimate auth.
            onAuthDone()
            try { Thread.sleep(250) } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        cout.write(byteArrayOf(1, if (ok) 0 else 1))
        cout.flush()
        if (ok) onAuthDone()
        return ok
    }

    /** Address bytes including the 2-byte port, or null if malformed. */
    private fun readAddress(inp: InputStream, atyp: Int, arm: () -> Unit = {}): ByteArray? {
        return when (atyp) {
            1 -> readFully(inp, 4 + 2, arm)
            4 -> readFully(inp, 16 + 2, arm)
            3 -> {
                val lenByte = readFully(inp, 1, arm) ?: return null
                val len = lenByte[0].toInt() and 0xff
                if (len == 0) return null
                val rest = readFully(inp, len + 2, arm) ?: return null
                byteArrayOf(lenByte[0]) + rest
            }
            else -> null
        }
    }

    private fun reply(cout: OutputStream, code: Int) {
        try {
            cout.write(
                byteArrayOf(5, code.toByte(), 0, 1, 0, 0, 0, 0, 0, 0),
            )
            cout.flush()
        } catch (ignored: IOException) {}
    }

    private fun pumpBoth(a: Socket, bIn: InputStream,
            bOut: OutputStream, bShutdownOutput: () -> Unit) {
        val t = Thread({
            try {
                pump(a.getInputStream(), bOut)
            } catch (ignored: IOException) {
            } finally {
                try { bShutdownOutput() } catch (ignored: IOException) {}
            }
        }, "icyng-engine-gateway-up")
        t.isDaemon = true
        t.start()
        try {
            pump(bIn, a.getOutputStream())
        } catch (ignored: IOException) {
        } finally {
            try { a.shutdownOutput() } catch (ignored: IOException) {}
        }
        // vc316 QA half-close: upstream FIN must not truncate
        // client upload; wait for the upload pump (stop()
        // closes both sockets and unblocks it).
        try { t.join() } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private fun pump(inp: InputStream, out: OutputStream) {
        val buf = ByteArray(32 * 1024)
        while (true) {
            val n = inp.read(buf)
            if (n < 0) return
            out.write(buf, 0, n)
            out.flush()
        }
    }

    private fun readFully(inp: InputStream, n: Int,
            arm: () -> Unit = {}): ByteArray? {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            // fix7 N7: re-arm the absolute deadline
            // before EVERY read, so trickled bytes inside
            // one readFully cannot extend the budget.
            arm()
            val r = inp.read(buf, off, n - off)
            if (r < 0) return null
            off += r
        }
        return buf
    }

    private fun readFully(inp: InputStream, n: Int,
            deadline: Long,
            setTimeout: (Int) -> Unit): ByteArray? {
        return readFully(inp, n) {
            val left = handshakeRemainingMs(deadline,
                System.currentTimeMillis())
            setTimeout(if (left < 1) 1 else left)
        }
    }

    internal class UdpAssociationGuard(
        private val expectedIp: InetAddress?,
        private val expectedPort: Int,
        private val peerIp: InetAddress?,
        private val pinDeadlineMs: Long,
    ) {
        private var pinned: InetSocketAddress? = null

        @Synchronized
        fun pinnedAddress(): InetSocketAddress? = pinned

        @Synchronized
        fun accept(sender: InetSocketAddress,
                data: ByteArray, nowMs: Long): Boolean {
            if (!isWellFormedUdpDatagram(data)) return false
            val p = pinned
            if (p != null) return sender == p
            if (nowMs > pinDeadlineMs) return false
            if (peerIp != null &&
                    sender.address != peerIp) return false
            if (expectedIp != null &&
                    sender.address != expectedIp) return false
            if (expectedPort > 0 &&
                    sender.port != expectedPort) return false
            pinned = sender
            return true
        }
    }

    companion object {
        @JvmStatic
        internal fun handshakeRemainingMs(deadlineMs: Long,
                nowMs: Long): Int {
            val left = deadlineMs - nowMs
            return when {
                left <= 0L -> 0
                left > Int.MAX_VALUE -> Int.MAX_VALUE
                else -> left.toInt()
            }
        }
        @JvmStatic
        internal fun isWellFormedUdpDatagram(
                data: ByteArray): Boolean {
            if (data.size < 4) return false
            if (data[0].toInt() != 0 || data[1].toInt() != 0) {
                return false
            }
            if (data[2].toInt() != 0) return false
            return when (data[3].toInt() and 0xff) {
                1 -> data.size >= 10
                3 -> data.size >= 5 &&
                    (data[4].toInt() and 0xff) > 0 &&
                    data.size >= 7 + (data[4].toInt() and 0xff)
                4 -> data.size >= 22
                else -> false
            }
        }


        internal const val TOTAL_HANDSHAKE_TIMEOUT_MS = 10_000
        const val MAX_CONNECTIONS = 128
        /** fix6 M5: first-sender pinning window after
         *  UDP ASSOCIATE; later unpinned datagrams drop. */
        const val UDP_PIN_WINDOW_MS = 10_000L
        /** fix6 M5: well-formed SOCKS5 UDP datagram:
         *  RSV(2)=0, FRAG=0 (fragments unsupported),
         *  ATYP 1/3/4 with a complete address + port and
         *  at least one payload byte. Pure; JVM-tested. */
        @JvmStatic fun validSocksUdpHeader(data: ByteArray): Boolean {
            if (data.size < 4 + 1 + 2 + 1) return false
            if (data[0].toInt() != 0 || data[1].toInt() != 0) {
                return false
            }
            if (data[2].toInt() != 0) return false // FRAG
            val headerLen = when (data[3].toInt() and 0xff) {
                1 -> 4 + 4 + 2
                4 -> 4 + 16 + 2
                3 -> {
                    val len = data[4].toInt() and 0xff
                    if (len == 0) return false
                    4 + 1 + len + 2
                }
                else -> return false
            }
            return data.size > headerLen
        }
        /** fix6 M5 pin rule, pure: pin only an unpinned
         *  association, only inside the window, only a
         *  loopback sender with a valid header; a pinned
         *  association never re-pins. */
        @JvmStatic fun udpPinAllowed(
                alreadyPinned: Boolean,
                associateAgeMs: Long,
                senderLoopback: Boolean,
                data: ByteArray): Boolean {
            return !alreadyPinned &&
                associateAgeMs in 0..UDP_PIN_WINDOW_MS &&
                senderLoopback &&
                validSocksUdpHeader(data)
        }
        @JvmStatic fun randomToken(): String {
            val b = ByteArray(18)
            java.security.SecureRandom().nextBytes(b)
            return b.joinToString("") { "%02x".format(it) }
        }
        @JvmStatic fun constantTimeEquals(a: ByteArray,
                b: ByteArray): Boolean =
            MessageDigest.isEqual(a, b)

        @JvmStatic fun readFully(input: InputStream,
                buf: ByteArray): Boolean {
            var off = 0
            while (off < buf.size) {
                val n = input.read(buf, off, buf.size - off)
                if (n < 0) return false
                off += n
            }
            return true
        }
    }
}
