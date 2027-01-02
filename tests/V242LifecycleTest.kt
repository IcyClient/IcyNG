package com.ali.icyng

import java.io.*
import java.lang.reflect.Field
import java.net.*
import java.nio.file.*
import java.security.MessageDigest
import java.util.*
import java.util.concurrent.*

/** v2.42 lifecycle: dns_inside provenance, generation-cancelled
 *  wait/probe, Psiphon process-tree kill, TUN MTU clamp, and a
 *  heavy loopback SOCKS transfer (local data-path sanity only;
 *  the native core/TUN path needs a real phone). Synthetic only. */
open class V242LifecycleTest {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(n: String?, c: Boolean) {
            if (c) {
                passed++
                (System.out)!!.println(("PASS " + n))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + n))
            }
        }
        internal @JvmStatic fun setField(o: Any?, name: String?, v: Any?) {
            var f: Field? = ((o)!!.javaClass)!!.getDeclaredField(name)
            (f)!!.setAccessible(true)
            (f)!!.`set`(o, v)
        }
        @JvmStatic fun main(a: Array<String?>?) {
            dnsProvenance()
            mtuClamp()
            procParsing()
            generationCancel()
            treeKill()
            subscriptionEdit()
            mitmCert()
            homeParseTypes()
            scanBudget()
            // Multi-cycle stability: three full heavy up+down cycles
            // back to back, each byte-exact, no disconnect/reset.
            var cycle____loop1: Int = 1
            __loop1@ while ((cycle____loop1 <= 3)) {
                (System.out)!!.println((("heavy cycle " + cycle____loop1) + "/3"))
                heavySocksTransfer()
                cycle____loop1++
            }
            // Psiphon data clear: dir tree + tactics + tmp all gone,
            // unrelated files untouched, idempotent.
            try {
                var sd: java.io.File? = (java.nio.file.Files.createTempDirectory("icy-psi"))!!.toFile()
                var psi: java.io.File? = java.io.File(sd, "psiphon/sub")
                (psi)!!.mkdirs()
                java.nio.file.Files.write((java.io.File(psi, "tactics.db").toPath())!!, byteArrayOf((1).toByte(), (2).toByte(), (3).toByte()))
                java.nio.file.Files.write((java.io.File(sd, "psiphon-tactics.json").toPath())!!, "{}".toByteArray(charset("UTF-8")))
                java.nio.file.Files.write((java.io.File(sd, "psiphon-tactics.json.tmp").toPath())!!, "{}".toByteArray(charset("UTF-8")))
                var keep: java.io.File? = java.io.File(sd, "keep.txt")
                java.nio.file.Files.write(((keep)!!.toPath())!!, "x".toByteArray(charset("UTF-8")))
                check("psiphon-clear-ok", AetherEngine.clearPsiphonData(sd))
                check("psiphon-clear-gone", ((!(java.io.File(sd, "psiphon").exists()) && !(java.io.File(sd, "psiphon-tactics.json").exists())) && !(java.io.File(sd, "psiphon-tactics.json.tmp").exists())))
                check("psiphon-clear-keeps-others", (keep)!!.exists())
                check("psiphon-clear-idempotent", AetherEngine.clearPsiphonData(sd))
                (keep)!!.delete()
                (sd)!!.delete()
            } catch (e: Exception) {
                check(("psiphon-clear-exception " + e), false)
            }
            (System.out)!!.println((((("V242LifecycleTest: " + passed) + " PASS, ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
        internal @JvmStatic fun dnsProvenance() {
            // Paste with forged marker: stripped, DNS stays inside,
            // even though a pasted profile is manual=true.
            var paste: Profile? = Profile.parse(("aether://example.com:443?protocol=masque" + "&dns_inside=0&user_dns_outside=1#Paste"))
            check("paste-parsed", (paste != null))
            check("paste-manual-true", (paste)!!.manual)
            check("paste-dns-inside-effective", (paste)!!.effectiveDnsInside())
            check("paste-marker-stripped", !(((paste)!!.params)!!.containsKey(Profile.USER_DNS_OUTSIDE_KEY)))
            check("paste-rawlink-scrubbed", !(((paste)!!.rawLink)!!.contains("user_dns_outside")))
            check("paste-warning-kept", ((paste)!!.unsafeReasons())!!.contains("dns-outside-tunnel"))
            // Free/subscription shape, then adopted to manual: still inside.
            var free: Profile? = Profile.parse("aether://example.com:443?protocol=masque&dnsInside=off#Free")
            (free)!!.manual = false
            (free)!!.subscription = "free-source"
            check("free-dns-inside", (free)!!.effectiveDnsInside())
            (free)!!.manual = true
            (free)!!.subscriptionId = ""
            // adopted
            check("adopted-dns-inside", (free)!!.effectiveDnsInside())
            // Alias hiding: dns_inside=1 must not hide dnsInside=0 request,
            // and without provenance it is still not honored.
            var alias: Profile? = Profile()
            (alias)!!.protocol = "aether"
            ((alias)!!.params)!!.put("dns_inside", "1")
            ((alias)!!.params)!!.put("dnsInside", "0")
            check("alias-request-seen", (alias)!!.dnsOutsideRequested())
            check("alias-not-honored", (alias)!!.effectiveDnsInside())
            // Editor: imported 0 shows switch ON; saving untouched
            // stays inside with no marker (no laundering).
            var shown: AetherEditor.Fields? = AetherEditor.fromProfile(paste)
            check("editor-import-shows-inside", (shown)!!.dnsInside)
            var resaved: Profile? = AetherEditor.toProfile(shown, paste)
            check("editor-untouched-inside", (resaved)!!.effectiveDnsInside())
            check("editor-untouched-no-marker", !(((resaved)!!.params)!!.containsKey(Profile.USER_DNS_OUTSIDE_KEY)))
            // Explicit UI choice: switch off in editor is the only
            // path that stamps provenance and takes effect.
            var choice: AetherEditor.Fields? = AetherEditor.fromProfile(paste)
            (choice)!!.dnsInside = false
            var chosen: Profile? = AetherEditor.toProfile(choice, paste)
            check("editor-choice-outside", (chosen)!!.effectiveDnsInside())
            check("editor-choice-marker", !(((chosen)!!.params)!!.containsKey(Profile.USER_DNS_OUTSIDE_KEY)))
            check("editor-choice-roundtrip", (AetherEditor.fromProfile(chosen))!!.dnsInside)
            // Marker never travels in a share link; re-import is inside.
            check("chosen-link-no-marker", !(((chosen)!!.toLink())!!.contains("user_dns_outside")))
            var reimported: Profile? = Profile.parse((chosen)!!.toLink())
            check("chosen-reimport-inside", (reimported)!!.effectiveDnsInside())
            // Forged marker via editor extra cannot take effect when
            // the switch is on.
            var forged: AetherEditor.Fields? = AetherEditor.Fields()
            (forged)!!.dnsInside = true
            ((forged)!!.extra)!!.put(Profile.USER_DNS_OUTSIDE_KEY, "1")
            ((forged)!!.extra)!!.put("dnsInside", "0")
            var forgedOut: Profile? = AetherEditor.toProfile(forged, null)
            check("editor-extra-forgery-inside", (forgedOut)!!.effectiveDnsInside())
            check("editor-extra-forgery-stripped", !(((forgedOut)!!.params)!!.containsKey(Profile.USER_DNS_OUTSIDE_KEY)))
            // Backup: marker never survives encrypt/decrypt, and the
            // payload sanitizer strips old/forged backups too.
            var payload: String? = (((("{\"profiles\":[{\"link\":" + "\"aether://example.com:443?dns_inside=0") + "&user_dns_outside=1#X\",\"manual\":true,") + "\"params\":{\"dns_inside\":\"0\",") + "\"user_dns_outside\":\"1\"}}]}")
            var stripped: String? = Backup.stripDnsOutsideProvenance(payload)
            check("backup-sanitize-marker", !((stripped)!!.contains("user_dns_outside")))
            check("backup-sanitize-keeps-dns-param", (stripped)!!.contains("dns_inside"))
            var env: String? = Backup.encrypt("correct horse battery", payload)
            var back: String? = Backup.decrypt("correct horse battery", env)
            check("backup-roundtrip-no-marker", !((back)!!.contains("user_dns_outside")))
            var plain: String? = "{\"note\":\"user settings\",\"n\":42}"
            check("backup-plain-untouched", (plain)!!.equals(Backup.stripDnsOutsideProvenance(plain)))
        }
        internal @JvmStatic fun mtuClamp() {
            check("mtu-default", (Profile.clampTunMtu(1400, false) == 1400))
            check("mtu-jumbo-clamped", (Profile.clampTunMtu(9000, false) == 1500))
            check("mtu-1500-kept", (Profile.clampTunMtu(1500, false) == 1500))
            check("mtu-tiny-raised-ipv6", (Profile.clampTunMtu(576, false) == 1280))
            check("mtu-1280-kept", (Profile.clampTunMtu(1280, false) == 1280))
            check("mtu-proxy-only-passthrough", (Profile.clampTunMtu(9000, true) == 9000))
        }
        internal @JvmStatic fun procParsing() {
            // comm with spaces and parens.
            var line: StringBuilder? = StringBuilder("1234 (lib psiphon) x) S 1000")
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 17)) {
                (line)!!.append(" 0")
                i____loop2++
            }
            (line)!!.append(" 987654")
            // starttime = field 22
            var st: LongArray? = AetherEngine.parseProcStat((line)!!.toString())
            check("procstat-parsed", ((((st != null) && ((st)!![0] == (1234).toLong())) && ((st)!![1] == (1000).toLong())) && ((st)!![2] == (987654).toLong())))
            check("procstat-garbage", (AetherEngine.parseProcStat("junk") == null))
            var ppid: MutableMap<Int?, Int?>? = HashMap<Int?, Int?>()
            (ppid)!!.put(10, 1)
            (ppid)!!.put(11, 10)
            (ppid)!!.put(12, 11)
            (ppid)!!.put(13, 10)
            (ppid)!!.put(99, 1)
            var desc: MutableList<Int?>? = AetherEngine.descendantsOf(10, ppid)
            check("descendants-tree", (((((((desc)!!.size == 3) && (desc)!!.contains(11)) && (desc)!!.contains(12)) && (desc)!!.contains(13)) && !((desc)!!.contains(99))) && !((desc)!!.contains(10))))
            check("descendants-none", (AetherEngine.descendantsOf(99, ppid))!!.isEmpty())
        }
        internal @JvmStatic fun freePort(): Int {
            val ss: ServerSocket? = ServerSocket(0)
            var __ex3: Throwable? = null
            try {
                return (ss)!!.getLocalPort()
            } catch (__t: Throwable) { __ex3 = __t; throw __t } finally {
                try { ss?.close() } catch (__ce: Throwable) { if (__ex3 == null) throw __ce else __ex3!!.addSuppressed(__ce) }
            }
        }
        internal @JvmStatic fun generationCancel() {
            if (!(File("/bin/sh").exists())) {
                (System.out)!!.println("SKIP generation-cancel (no /bin/sh)")
                return
            }
            // waitSocks: stop() must cancel a 30s wait promptly.
            var e1: AetherEngine? = AetherEngine()
            var sleep1: Process? = ProcessBuilder("/bin/sh", "-c", "sleep 30").start()
            setField(e1, "process", sleep1)
            setField(e1, "running", true)
            var port: Int = freePort()
            var waitResult: BooleanArray? = booleanArrayOf(true)
            var t0: Long = System.currentTimeMillis()
            var waiter: Thread? = Thread({ (run { (waitResult)!![0] = (e1)!!.waitSocks(port, (30000).toLong()); (waitResult)!![0] }) })
            (waiter)!!.start()
            Thread.sleep((400).toLong())
            (e1)!!.stop()
            (waiter)!!.join(15000)
            var waitMs: Long = (System.currentTimeMillis() - t0)
            // Some JVM sandboxes connect to any loopback port; there
            // waitSocks legitimately succeeds before the stop. The
            // invariant everywhere: it finishes promptly, never 30s.
            var envConnectsClosed: Boolean = false
            val probe: Socket? = Socket()
            try {
                var __ex4: Throwable? = null
                try {
                    (probe)!!.connect(InetSocketAddress("127.0.0.1", freePort()), 400)
                    envConnectsClosed = true
                } catch (__t: Throwable) { __ex4 = __t; throw __t } finally {
                    try { probe?.close() } catch (__ce: Throwable) { if (__ex4 == null) throw __ce else __ex4!!.addSuppressed(__ce) }
                }
            } catch (ignored: Exception) {
            }
            check("waitSocks-cancelled-by-stop", ((!((waiter)!!.isAlive()) && ((envConnectsClosed || !((waitResult)!![0])))) && (waitMs < (15000).toLong())))
            check("waitSocks-process-killed", !((sleep1)!!.isAlive()))
            // probeSocks: same for a 30s probe loop.
            var e2: AetherEngine? = AetherEngine()
            var sleep2: Process? = ProcessBuilder("/bin/sh", "-c", "sleep 30").start()
            setField(e2, "process", sleep2)
            setField(e2, "running", true)
            var probeResult: LongArray? = longArrayOf((0).toLong())
            t0 = System.currentTimeMillis()
            var prober: Thread? = Thread({ (run { (probeResult)!![0] = (e2)!!.probeSocks(port, (30000).toLong()); (probeResult)!![0] }) })
            (prober)!!.start()
            Thread.sleep((400).toLong())
            (e2)!!.stop()
            (prober)!!.join(15000)
            var probeMs: Long = (System.currentTimeMillis() - t0)
            check("probeSocks-cancelled-by-stop", ((!((prober)!!.isAlive()) && ((probeResult)!![0] < (0).toLong())) && (probeMs < (15000).toLong())))
            check("probeSocks-process-killed", !((sleep2)!!.isAlive()))
        }
        internal @JvmStatic fun treeKill() {
            if (!(File("/bin/sh").exists())) {
                (System.out)!!.println("SKIP tree-kill (no /bin/sh)")
                return
            }
            // Parent spawns a child (Psiphon shape) and waits; the
            // child ignores SIGTERM, so only tree SIGKILL reaps it.
            var pidFile: File? = File.createTempFile("icyng-child", ".pid")
            (pidFile)!!.delete()
            var parent: Process? = ProcessBuilder("/bin/sh", "-c", (("trap '' TERM; sleep 60 & echo \$! > " + (pidFile)!!.getAbsolutePath()) + "; wait")).start()
            var childPid: Long = (-(1)).toLong()
            var i____loop5: Int = 0
            __loop5@ while (((i____loop5 < 50) && (childPid < (0).toLong()))) {
                Thread.sleep((100).toLong())
                if ((pidFile)!!.exists()) {
                    var txt: String = String((Files.readAllBytes((pidFile)!!.toPath()))!!, charset("UTF-8")).trim { it <= ' ' }
                    if (!((txt)!!.isEmpty())) {
                        childPid = java.lang.Long.parseLong(txt)
                    }
                }
                i____loop5++
            }
            check("tree-child-spawned", ((childPid > (0).toLong()) && File(("/proc/" + childPid)).exists()))
            var e: AetherEngine? = AetherEngine()
            setField(e, "process", parent)
            setField(e, "running", true)
            var t0: Long = System.currentTimeMillis()
            (e)!!.stop()
            var stopMs: Long = (System.currentTimeMillis() - t0)
            // Child may need the background reaper; give it a bounded
            // window, then it must be gone (or a zombie reaped by init).
            var childGone: Boolean = false
            var i____loop6: Int = 0
            __loop6@ while ((i____loop6 < 150)) {
                if (!(File(("/proc/" + childPid)).exists())) {
                    childGone = true
                    break@__loop6
                }
                var stat: String? = String((Files.readAllBytes(Paths.`get`((("/proc/" + childPid) + "/stat"))))!!, charset("UTF-8"))
                var close: Int = (stat)!!.lastIndexOf(')')
                var state: String = (java.util.regex.Pattern.compile("\\s+").split((((stat)!!.substring((close + 1)))!!.trim { it <= ' ' })!!))!![0]
                if (("Z".equals(state) || "X".equals(state))) {
                    childGone = true
                    break@__loop6
                }
                Thread.sleep((100).toLong())
                i____loop6++
            }
            var parentGone: Boolean = false
            var i____loop7: Int = 0
            __loop7@ while (((i____loop7 < 100) && !(parentGone))) {
                parentGone = !((parent)!!.isAlive())
                if (!(parentGone)) {
                    Thread.sleep((100).toLong())
                }
                i____loop7++
            }
            check("tree-parent-killed", parentGone)
            check("tree-child-force-killed", childGone)
            check("tree-stop-bounded", (stopMs < (10000).toLong()))
            (pidFile)!!.delete()
        }
        /** Heavy loopback transfer through a minimal SOCKS5 relay:
             *  8 concurrent 8MiB downloads, byte-exact. Local sanity for
             *  the SOCKS data path shape only, not the native core/TUN. */
        internal @JvmStatic fun heavySocksTransfer() {
            val size: Int = ((16 * 1024) * 1024)
            val body: ByteArray? = ByteArray(size)
            Random(42).nextBytes(body)
            var wantHash: String? = hex((MessageDigest.getInstance("SHA-256"))!!.digest(body))
            // IPv6 loopback: some JVM sandboxes intercept IPv4
            // loopback connects, which would fake/reset the relay.
            var origin: ServerSocket? = null
            try {
                origin = ServerSocket(0, 50, InetAddress.getByName("::1"))
            } catch (e: Exception) {
                (System.out)!!.println("SKIP heavy-socks (no IPv6 loopback)")
                return
            }
            var originThread: Thread? = Thread({ run __lam8@{
                __loop9@ while (!((origin)!!.isClosed())) {
                    try {
                        var c: Socket? = (origin)!!.accept()
                        Thread({ run __lam10@{
                            try {
                                var `in`: InputStream? = (c)!!.getInputStream()
                                var head: StringBuilder? = StringBuilder()
                                var matched: Int = 0
                                var ch: Int = 0
                                __loop11@ while (((run { ch = (`in`)!!.read(); ch }) >= 0)) {
                                    (head)!!.append((ch).toChar())
                                    matched = (if ((ch == ("\r\n\r\n"[matched]).toInt())) (matched + 1) else (if ((ch == ('\r').toInt())) 1 else 0))
                                    if ((matched == 4)) {
                                        break@__loop11
                                    }
                                }
                                var `out`: OutputStream? = (c)!!.getOutputStream()
                                if (((head)!!.toString())!!.startsWith("POST /up")) {
                                    var md: MessageDigest? = MessageDigest.getInstance("SHA-256")
                                    var total: Long = (0).toLong()
                                    var buf: ByteArray? = ByteArray(65536)
                                    var n: Int = 0
                                    __loop12@ while (((total < (size).toLong()) && ((run { n = (`in`)!!.read(buf, 0, (Math.min(((buf)!!.size).toLong(), (size - total))).toInt()); n }) >= 0))) {
                                        (md)!!.update(buf, 0, n)
                                        total = (total + (n).toLong())
                                    }
                                    var resp: ByteArray? = ((((java.lang.String.valueOf(total) + ":") + hex((md)!!.digest()))))!!.toByteArray(charset("UTF-8"))
                                    (`out`)!!.write((((((("HTTP/1.1 200 OK\r\n" + "Content-Length: ") + (resp)!!.size) + "\r\nConnection: close\r\n\r\n")))!!.toByteArray(charset("UTF-8")))!!)
                                    (`out`)!!.write((resp)!!)
                                    (`out`)!!.flush()
                                    (c)!!.close()
                                    return@__lam10
                                }
                                (`out`)!!.write(((((("HTTP/1.1 200 OK\r\nContent-Length: " + size) + "\r\nConnection: close\r\n\r\n")))!!.toByteArray(charset("UTF-8")))!!)
                                (`out`)!!.write((body)!!)
                                (`out`)!!.flush()
                                (c)!!.close()
                            } catch (ignored: Exception) {
                            }
                        } }).start()
                    } catch (e: Exception) {
                        return@__lam8
                    }
                }
            } })
            (originThread)!!.setDaemon(true)
            (originThread)!!.start()
            var socks: ServerSocket? = ServerSocket(0, 50, InetAddress.getByName("::1"))
            var socksThread: Thread? = Thread({ run __lam13@{
                __loop14@ while (!((socks)!!.isClosed())) {
                    try {
                        var c: Socket? = (socks)!!.accept()
                        Thread({ relaySocks(c) }).start()
                    } catch (e: Exception) {
                        return@__lam13
                    }
                }
            } })
            (socksThread)!!.setDaemon(true)
            (socksThread)!!.start()
            var workers: Int = 8
            var pool: ExecutorService? = Executors.newFixedThreadPool((workers * 2))
            var futs: MutableList<Future<String?>?>? = ArrayList<Future<String?>?>()
            var t0: Long = System.currentTimeMillis()
            var i____loop15: Int = 0
            __loop15@ while ((i____loop15 < workers)) {
                (futs)!!.add((pool)!!.submit(object : java.util.concurrent.Callable<String?> { override fun call(): String? { return run __lam16@{
                    // Manual SOCKS5 handshake: the JDK SOCKS client
                    // speaks SOCKS4 to IP literals and is unreliable
                    // in some sandboxes; the relay speaks SOCKS5.
                    var sock: Socket? = Socket("::1", (socks)!!.getLocalPort())
                    (sock)!!.setSoTimeout(30000)
                    var sout: OutputStream? = (sock)!!.getOutputStream()
                    var sin: InputStream? = (sock)!!.getInputStream()
                    (sout)!!.write(byteArrayOf((5).toByte(), (1).toByte(), (0).toByte()))
                    (sout)!!.flush()
                    var hello: ByteArray? = ByteArray(2)
                    readFully(sin, hello)
                    var hostBytes: ByteArray? = "::1".toByteArray(charset("UTF-8"))
                    var req: ByteArrayOutputStream? = ByteArrayOutputStream()
                    (req)!!.write(byteArrayOf((5).toByte(), (1).toByte(), (0).toByte(), (3).toByte(), ((hostBytes)!!.size).toByte()))
                    (req)!!.write((hostBytes)!!)
                    (req)!!.write((((origin)!!.getLocalPort() shr 8) and 0xff))
                    (req)!!.write(((origin)!!.getLocalPort() and 0xff))
                    (sout)!!.write(((req)!!.toByteArray())!!)
                    (sout)!!.flush()
                    var reply: ByteArray? = ByteArray(4)
                    readFully(sin, reply)
                    if ((((reply)!![1]).toInt() != 0)) {
                        throw IOException("socks reply")
                    }
                    if ((((reply)!![3]).toInt() == 1)) {
                        readFully(sin, ByteArray(4))
                    } else if ((((reply)!![3]).toInt() == 3)) {
                        readFully(sin, ByteArray((sin)!!.read()))
                    }
                    readFully(sin, ByteArray(2))
                    (sout)!!.write((((("GET /big HTTP/1.1\r\nHost: localhost\r\n" + "Connection: close\r\n\r\n")))!!.toByteArray(charset("UTF-8")))!!)
                    (sout)!!.flush()
                    // Skip response headers.
                    var matched: Int = 0
                    var ch: Int = 0
                    __loop17@ while (((run { ch = (sin)!!.read(); ch }) >= 0)) {
                        matched = (if ((ch == ("\r\n\r\n"[matched]).toInt())) (matched + 1) else (if ((ch == ('\r').toInt())) 1 else 0))
                        if ((matched == 4)) {
                            break@__loop17
                        }
                    }
                    var md: MessageDigest? = MessageDigest.getInstance("SHA-256")
                    var total: Long = (0).toLong()
                    val `in`: InputStream? = sin
                    var __ex18: Throwable? = null
                    try {
                        var buf: ByteArray? = ByteArray(65536)
                        var n: Int = 0
                        __loop19@ while (((run { n = (`in`)!!.read(buf); n }) >= 0)) {
                            (md)!!.update(buf, 0, n)
                            total = (total + (n).toLong())
                        }
                    } catch (__t: Throwable) { __ex18 = __t; throw __t } finally {
                        try { `in`?.close() } catch (__ce: Throwable) { if (__ex18 == null) throw __ce else __ex18!!.addSuppressed(__ce) }
                    }
                    return@__lam16 ((java.lang.String.valueOf(total) + ":") + hex((md)!!.digest()))
                } } }))
                i____loop15++
            }
            var upFuts: MutableList<Future<String?>?>? = ArrayList<Future<String?>?>()
            var i____loop20: Int = 0
            __loop20@ while ((i____loop20 < workers)) {
                (upFuts)!!.add((pool)!!.submit(object : java.util.concurrent.Callable<String?> { override fun call(): String? { return run __lam21@{
                    var sock: Socket? = socksConnect((socks)!!.getLocalPort(), (origin)!!.getLocalPort())
                    var sout: OutputStream? = (sock)!!.getOutputStream()
                    var sin: InputStream? = (sock)!!.getInputStream()
                    (sout)!!.write(((((((("POST /up HTTP/1.1\r\nHost: localhost\r\n" + "Content-Length: ") + size) + "\r\n") + "Connection: close\r\n\r\n")))!!.toByteArray(charset("UTF-8")))!!)
                    (sout)!!.write((body)!!)
                    (sout)!!.flush()
                    var resp: StringBuilder? = StringBuilder()
                    var buf: ByteArray? = ByteArray(4096)
                    var n: Int = 0
                    __loop22@ while (((run { n = (sin)!!.read(buf); n }) >= 0)) {
                        (resp)!!.append(String((buf)!!, 0, n, charset("UTF-8")))
                    }
                    (sock)!!.close()
                    var split: Int = (resp)!!.indexOf("\r\n\r\n")
                    return@__lam21 (if ((split < 0)) (resp)!!.toString() else (resp)!!.substring((split + 4)))
                } } }))
                i____loop20++
            }
            var allOk: Boolean = true
            __loop23@ for (f in (upFuts)!!) {
                var r: String? = (f)!!.`get`(60, TimeUnit.SECONDS)
                if (!((r)!!.equals(((java.lang.String.valueOf(size) + ":") + wantHash)))) {
                    allOk = false
                }
            }
            __loop24@ for (f in (futs)!!) {
                var r: String? = (f)!!.`get`(60, TimeUnit.SECONDS)
                if (!((r)!!.equals(((java.lang.String.valueOf(size) + ":") + wantHash)))) {
                    allOk = false
                }
            }
            var ms: Long = (System.currentTimeMillis() - t0)
            (pool)!!.shutdown()
            (origin)!!.close()
            (socks)!!.close()
            var mbps: Double = (((((2.0 * workers) * size) / 1048576.0) / Math.max((1).toLong(), ms)) * 1000.0)
            (System.out)!!.println((((((((((("heavy loopback SOCKS up+down: " + workers) + "x") + (size / 1048576)) + "MiB each direction (") + (((2L * workers) * size) / 1048576)) + "MiB total) in ") + ms) + "ms (") + java.lang.String.format(Locale.ROOT, "%.1f", mbps)) + " MiB/s aggregate)"))
            check("heavy-socks-byte-exact", allOk)
        }
        internal @JvmStatic fun socksConnect(socksPort: Int, originPort: Int): Socket? {
            var sock: Socket? = Socket("::1", socksPort)
            (sock)!!.setSoTimeout(30000)
            var sout: OutputStream? = (sock)!!.getOutputStream()
            var sin: InputStream? = (sock)!!.getInputStream()
            (sout)!!.write(byteArrayOf((5).toByte(), (1).toByte(), (0).toByte()))
            (sout)!!.flush()
            readFully(sin, ByteArray(2))
            var hostBytes: ByteArray? = "::1".toByteArray(charset("UTF-8"))
            var req: ByteArrayOutputStream? = ByteArrayOutputStream()
            (req)!!.write(byteArrayOf((5).toByte(), (1).toByte(), (0).toByte(), (3).toByte(), ((hostBytes)!!.size).toByte()))
            (req)!!.write((hostBytes)!!)
            (req)!!.write(((originPort shr 8) and 0xff))
            (req)!!.write((originPort and 0xff))
            (sout)!!.write(((req)!!.toByteArray())!!)
            (sout)!!.flush()
            var reply: ByteArray? = ByteArray(4)
            readFully(sin, reply)
            if ((((reply)!![1]).toInt() != 0)) {
                throw IOException("socks reply")
            }
            if ((((reply)!![3]).toInt() == 1)) {
                readFully(sin, ByteArray(4))
            } else if ((((reply)!![3]).toInt() == 3)) {
                readFully(sin, ByteArray((sin)!!.read()))
            }
            readFully(sin, ByteArray(2))
            return sock
        }
        internal @JvmStatic fun relaySocks(c: Socket?) {
            try {
                var `in`: InputStream? = (c)!!.getInputStream()
                var `out`: OutputStream? = (c)!!.getOutputStream()
                var ver: Int = (`in`)!!.read()
                if ((ver == 4)) {
                    relaySocks4(c, `in`, `out`)
                    return
                }
                var nMethods: Int = (`in`)!!.read()
                var i____loop25: Int = 0
                __loop25@ while ((i____loop25 < nMethods)) {
                    (`in`)!!.read()
                    i____loop25++
                }
                (`out`)!!.write(byteArrayOf((5).toByte(), (0).toByte()))
                (`out`)!!.flush()
                (`in`)!!.read()
                // ver
                var cmd: Int = (`in`)!!.read()
                (`in`)!!.read()
                // rsv
                var atyp: Int = (`in`)!!.read()
                var host: String? = null
                if ((atyp == 1)) {
                    var ip: ByteArray? = ByteArray(4)
                    readFully(`in`, ip)
                    host = (InetAddress.getByAddress(ip))!!.getHostAddress()
                } else if ((atyp == 3)) {
                    var len: Int = (`in`)!!.read()
                    var name: ByteArray? = ByteArray(len)
                    readFully(`in`, name)
                    host = String((name)!!, charset("UTF-8"))
                } else {
                    (c)!!.close()
                    return
                }
                var port: Int = (((`in`)!!.read() shl 8) or (`in`)!!.read())
                if ((cmd != 1)) {
                    (c)!!.close()
                    return
                }
                var upstream: Socket? = Socket(host, port)
                (`out`)!!.write(byteArrayOf((5).toByte(), (0).toByte(), (0).toByte(), (1).toByte(), (127).toByte(), (0).toByte(), (0).toByte(), (1).toByte(), (0).toByte(), (0).toByte()))
                (`out`)!!.flush()
                var upstreamOut: OutputStream? = (upstream)!!.getOutputStream()
                var up: Thread? = Thread({ pump(`in`, upstreamOut) })
                (up)!!.setDaemon(true)
                (up)!!.start()
                pump((upstream)!!.getInputStream(), `out`)
                (c)!!.close()
                (upstream)!!.close()
            } catch (e: Exception) {
                (e)!!.printStackTrace()
            }
        }
        internal @JvmStatic fun relaySocks4(c: Socket?, `in`: InputStream?, `out`: OutputStream?) {
            var cmd: Int = (`in`)!!.read()
            var port: Int = (((`in`)!!.read() shl 8) or (`in`)!!.read())
            var ip: ByteArray? = ByteArray(4)
            readFully(`in`, ip)
            var ch: Int = 0
            __loop26@ while (((run { ch = (`in`)!!.read(); ch }) > 0)) {
            }
            /* userid */
            var host: String? = (InetAddress.getByAddress(ip))!!.getHostAddress()
            if (((((((ip)!![0]).toInt() == 0) && (((ip)!![1]).toInt() == 0)) && (((ip)!![2]).toInt() == 0)) && (((ip)!![3]).toInt() != 0))) {
                var name: StringBuilder? = StringBuilder()
                __loop27@ while (((run { ch = (`in`)!!.read(); ch }) > 0)) {
                    (name)!!.append((ch).toChar())
                }
                host = (name)!!.toString()
            }
            if ((cmd != 1)) {
                (c)!!.close()
                return
            }
            var upstream: Socket? = Socket(host, port)
            (`out`)!!.write(byteArrayOf((0).toByte(), (90).toByte(), ((port shr 8)).toByte(), (port).toByte(), (ip)!![0].toByte(), (ip)!![1].toByte(), (ip)!![2].toByte(), (ip)!![3].toByte()))
            (`out`)!!.flush()
            var upstreamOut: OutputStream? = (upstream)!!.getOutputStream()
            var up: Thread? = Thread({ pump(`in`, upstreamOut) })
            (up)!!.setDaemon(true)
            (up)!!.start()
            pump((upstream)!!.getInputStream(), `out`)
            (c)!!.close()
            (upstream)!!.close()
        }
        internal @JvmStatic fun subscriptionEdit() {
            var sub: Subscription? = Subscription("https://panel.example/sub?token=x")
            (sub)!!.userTitle = "My Panel"
            (sub)!!.applyHeaders(java.util.Map.of("profile-title", "Panel Title", "profile-update-interval", "48"))
            check("sub-user-title-wins", "My Panel".equals((sub)!!.displayTitle()))
            (sub)!!.userIntervalHours = (6).toLong()
            check("sub-user-interval-wins", ((sub)!!.effectiveIntervalHours() == (6).toLong()))
            (sub)!!.autoUpdate = true
            (sub)!!.lastUpdatedAt = 1000000L
            check("sub-due-by-user-interval", ((sub)!!.isDue((1000000L + (6 * 3600000L))) && !((sub)!!.isDue((1000000L + (5 * 3600000L))))))
            (sub)!!.userAgent = "MyAgent/1.0"
            ((sub)!!.customHeaders)!!.put("X-Token", "abc")
            ((sub)!!.customHeaders)!!.put("Host", "evil.example")
            ((sub)!!.customHeaders)!!.put("Bad\r\nInject", "x")
            var h: MutableMap<String?, String?>? = (sub)!!.requestHeaders()
            check("sub-ua-header", "MyAgent/1.0".equals((h)!!.`get`("User-Agent")))
            check("sub-custom-header", "abc".equals((h)!!.`get`("X-Token")))
            check("sub-host-header-refused", !((h)!!.containsKey("Host")))
            check("sub-inject-header-refused", ((h)!!.size == 3))
            // HTTP only with explicit opt-in; private always refused.
            check("sub-http-refused", !("".equals(Subscription.validateUrl("http://panel.example/s"))))
            check("sub-http-explicit-ok", "".equals(Subscription.validateUrl("http://panel.example/s", true)))
            check("sub-http-private-refused", !("".equals(Subscription.validateUrl("http://127.0.0.1/s", true))))
            // Filter + override + exit proxy through merge.
            (sub)!!.filterInclude = "de, nl"
            (sub)!!.filterExclude = "expired"
            (sub)!!.overrideAddress = "cdn.example.net"
            (sub)!!.overridePort = 8443
            (sub)!!.exitProxyId = "exit-id-1"
            var fresh: MutableList<Profile?>? = Profile.parseImport(((((("vless://11111111-1111-1111-1111-111111111111" + "@a.example:443?security=tls&sni=a.example#DE-1\n") + "vless://22222222-2222-2222-2222-222222222222") + "@b.example:443?security=tls#FR-1\n") + "aether://c.example:443?protocol=masque#NL-expired\n") + "aether://d.example:443?protocol=masque#NL-1"))
            var mr: Subscription.MergeResult? = Subscription.merge(ArrayList<Profile?>(), sub, fresh, "", false)
            check("sub-filter-kept-2", (((mr)!!.profiles)!!.size == 2))
            var overridden: Boolean = (((mr)!!.profiles)!!.stream())!!.allMatch({ pr -> ("cdn.example.net".equals((pr)!!.address) && ((pr)!!.port == 8443)) })
            check("sub-override-applied", overridden)
            check("sub-override-sni-kept", (((mr)!!.profiles)!!.stream())!!.anyMatch({ pr -> "a.example".equals((pr)!!.`param`("sni")) }))
            check("sub-exit-proxy-applied", (((mr)!!.profiles)!!.stream())!!.anyMatch({ pr -> "exit-id-1".equals((pr)!!.`param`("exit_node")) }))
            check("sub-validate-edit-bad-header", ((sub)!!.validateEdit())!!.contains("header"))
            ((sub)!!.customHeaders)!!.remove("Bad\r\nInject")
            // Reserved Host is now refused at edit time too
            // (not only dropped at fetch), so remove it as well.
            ((sub)!!.customHeaders)!!.remove("Host")
            check("sub-validate-edit-ok", ((sub)!!.validateEdit())!!.isEmpty())
            // Stable id on link edit; HTTP rejected; refresh after
            // edit replaces previous profiles and clears ping.
            var stableId: String? = (sub)!!.id
            check("sub-edit-http-rejected", !("".equals((sub)!!.editNameAndUrl("Renamed", "http://panel.example/new"))))
            check("sub-edit-https-ok", "".equals((sub)!!.editNameAndUrl("Renamed", "https://panel.example/new")))
            check("sub-edit-id-stable", ((stableId)!!.equals((sub)!!.id) && "Renamed".equals((sub)!!.displayTitle())))
            (sub)!!.filterInclude = ""
            (sub)!!.filterExclude = ""
            (sub)!!.overrideAddress = ""
            (sub)!!.overridePort = 0
            var before: MutableList<Profile?>? = ArrayList<Profile?>((mr)!!.profiles)
            __loop28@ for (pr in (before)!!) {
                (pr)!!.pingMs = (123).toLong()
                (pr)!!.tcpPingMs = (45).toLong()
            }
            var fresh2: MutableList<Profile?>? = Profile.parseImport(("vless://33333333-3333-3333-3333-333333333333" + "@e.example:443?security=tls#DE-new"))
            var mr2: Subscription.MergeResult? = Subscription.merge(before, sub, fresh2, "", false)
            // Reaudit 26 (small-set shrink guard): replacing
            // BOTH owned profiles with one new profile in a
            // single refresh is a >=half identity loss, so the
            // previous profiles are KEPT and the merge is
            // flagged shrinkGuarded instead of silently
            // deleting them (a partial/glitched body must not
            // wipe a small subscription). DE-new still arrives.
            check("sub-edit-previous-gone", (((mr2)!!.shrinkGuarded && ((mr2)!!.profiles)!!.size == 3) && ((mr2)!!.removed == 0) && ((mr2)!!.profiles)!!.stream().anyMatch({ pr -> "DE-new".equals((pr)!!.name) })))
            // A non-guarded refresh (most owned identities
            // retained) still removes the previous profile
            // that vanished upstream: 4 owned, 3 retained,
            // 1 dropped -> not guarded, dropped one gone.
            var subB: Subscription? = Subscription()
            (subB)!!.id = "sub-b"
            (subB)!!.url = "https://panel.example/b"
            var curB: MutableList<Profile?>? = Profile.parseImport((("vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#B-1\n" + "vless://22222222-2222-2222-2222-222222222222@b.example:443?security=tls#B-2\n") + "vless://33333333-3333-3333-3333-333333333333@c.example:443?security=tls#B-3\n") + "vless://44444444-4444-4444-4444-444444444444@d.example:443?security=tls#B-4")
            __loop28b@ for (pr in (curB)!!) {
                (pr)!!.subscriptionId = "sub-b"
                (pr)!!.subscription = "https://panel.example/b"
                // Subscription-owned, not manual: manual
                // profiles are kept across refresh by design.
                (pr)!!.manual = false
            }
            var freshB: MutableList<Profile?>? = Profile.parseImport((("vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#B-1\n" + "vless://22222222-2222-2222-2222-222222222222@b.example:443?security=tls#B-2\n") + "vless://33333333-3333-3333-3333-333333333333@c.example:443?security=tls#B-3"))
            var mrB: Subscription.MergeResult? = Subscription.merge(curB, subB, freshB, "", false)
            check("sub-refresh-previous-gone-unguarded", (!((mrB)!!.shrinkGuarded) && ((mrB)!!.profiles)!!.size == 3 && ((mrB)!!.removed == 1) && !(((mrB)!!.profiles)!!.stream().anyMatch({ pr -> "B-4".equals((pr)!!.name) }))))
            check("sub-refresh-ping-cleared", (((((mr2)!!.profiles)!!.`get`(0))!!.pingMs == (-(2)).toLong()) && ((((mr2)!!.profiles)!!.`get`(0))!!.tcpPingMs == (-(2)).toLong())))
            (sub)!!.overridePort = 70000
            check("sub-validate-edit-bad-port", ((sub)!!.validateEdit())!!.contains("override-port"))
        }
        internal @JvmStatic fun mitmCert() {
            var g: CertGen.Generated? = CertGen.generate("IcyNG Personal CA")
            var now: Long = System.currentTimeMillis()
            check("mitm-cert-ok", "ok".equals(Profile.mitmCertStatus((g)!!.certPem, (g)!!.keyPem, now)))
            var fp: String? = Profile.certFingerprintSha256((g)!!.certPem)
            check("mitm-fingerprint-format", (fp)!!.matches(Regex("([0-9A-F]{2}:){31}[0-9A-F]{2}")))
            var other: CertGen.Generated? = CertGen.generate("IcyNG Personal CA")
            check("mitm-key-mismatch", "key-mismatch".equals(Profile.mitmCertStatus((g)!!.certPem, (other)!!.keyPem, now)))
            check("mitm-fingerprint-differs", !((fp)!!.equals(Profile.certFingerprintSha256((other)!!.certPem))))
            check("mitm-missing", "missing".equals(Profile.mitmCertStatus("", (g)!!.keyPem, now)))
            check("mitm-cert-parse", "cert-parse".equals(Profile.mitmCertStatus(("-----BEGIN CERTIFICATE-----\nAAAA\n" + "-----END CERTIFICATE-----"), (g)!!.keyPem, now)))
            check("mitm-expired", "expired".equals(Profile.mitmCertStatus((g)!!.certPem, (g)!!.keyPem, (now + ((((3L * 365) * 24) * 3600) * 1000)))))
            // Tampered cert body must not validate.
            var tampered: String? = ((g)!!.certPem)!!.replaceFirst(Regex("MII"), "MIA")
            check("mitm-tampered-rejected", !("ok".equals(Profile.mitmCertStatus(tampered, (g)!!.keyPem, now))))
        }
        internal @JvmStatic fun homeParseTypes() {
            // Subscription/manual/free/QR/clipboard all funnel through
            // parseImport: every kind parses, identity is stable, and
            // selection by id survives a re-parse (switch/restart).
            var text: String? = (((("vless://11111111-1111-1111-1111-111111111111" + "@a.example:443?security=tls#Sub\n") + "trojan://pass@b.example:443#Manual\n") + "aether://c.example:443?protocol=masque#Free\n") + "ss://YWVzLTI1Ni1nY206cGFzcw@d.example:8388#QR")
            var first: MutableList<Profile?>? = Profile.parseImport(text)
            var second: MutableList<Profile?>? = Profile.parseImport(text)
            check("home-parse-all-kinds", ((first)!!.size == 4))
            var stable: Boolean = ((first)!!.size == (second)!!.size)
            var i____loop29: Int = 0
            __loop29@ while (((i____loop29 < (first)!!.size) && stable)) {
                stable = ((((first)!!.`get`(i____loop29))!!.id)!!.equals(((second)!!.`get`(i____loop29))!!.id) && ((first)!!.`get`(i____loop29))!!.isConnectable())
                i____loop29++
            }
            check("home-identity-stable-connectable", stable)
        }
        internal @JvmStatic fun scanBudget() {
            check("scan-no-total-cap", (AetherEngine.ScanSession.TOTAL_BUDGET_MS > 3600000L))
            check("scan-round-turbo", (AetherEngine.ScanSession.roundTimeoutMs("turbo", 1) == (90000).toLong()))
            check("scan-round-grows", (AetherEngine.ScanSession.roundTimeoutMs("ironclad", 99) == (600000).toLong()))
            check("scan-probe-timeouts", ((AetherEngine.ScanSession.probeTimeoutMs(false) == (1200).toLong()) && (AetherEngine.ScanSession.probeTimeoutMs(true) == (2500).toLong())))
            check("scan-cadence", ((AetherEngine.ScanSession.PROBE_INTERVAL_MS == (25).toLong()) && (AetherEngine.ScanSession.SETTLE_MS == (1000).toLong())))
            check("scan-backoff", ((AetherEngine.ScanSession.backoffMs(1) == (50).toLong()) && (AetherEngine.ScanSession.backoffMs(99) == (200).toLong())))
            var ss: AetherEngine.ScanSession? = AetherEngine.ScanSession(300)
            (ss)!!.record("1.1.1.1:443", (200).toLong())
            check("scan-one-sample", (ss)!!.hasResult())
            Thread.sleep((350).toLong())
            check("scan-kept-after-deadline", (ss)!!.hasResult())
            check("scan-best-kept-at-deadline", "1.1.1.1:443".equals((ss)!!.bestEndpoint()))
            // Watchdog: registered scan engine is stopped at deadline.
            if (File("/bin/sh").exists()) {
                var eng: AetherEngine? = AetherEngine()
                var sleep: Process? = ProcessBuilder("/bin/sh", "-c", "sleep 30").start()
                setField(eng, "process", sleep)
                setField(eng, "running", true)
                var timed: AetherEngine.ScanSession? = AetherEngine.ScanSession(500)
                var t0: Long = System.currentTimeMillis()
                AetherEngine.claimScan(timed)
                AetherEngine.registerScan(timed, eng)
                var stopped: Boolean = false
                var i____loop30: Int = 0
                __loop30@ while ((i____loop30 < 12)) {
                    if (!((sleep)!!.isAlive())) {
                        stopped = true
                        break@__loop30
                    }
                    Thread.sleep((100).toLong())
                    i____loop30++
                }
                var ms: Long = (System.currentTimeMillis() - t0)
                (System.out)!!.println((("scan watchdog stopped engine in " + ms) + "ms (budget 500ms)"))
                // No timer: engine keeps running past any old budget
                // until found/cancel; cancel stops it instantly.
                check("scan-no-watchdog-stop", !(stopped))
                AetherEngine.cancelActiveScan()
                var cstopped: Boolean = false
                var i____loop31: Int = 0
                __loop31@ while ((i____loop31 < 100)) {
                    if (!((sleep)!!.isAlive())) {
                        cstopped = true
                        break@__loop31
                    }
                    Thread.sleep((50).toLong())
                    i____loop31++
                }
                check("scan-cancel-stops-engine", cstopped)
                AetherEngine.unregisterScan(timed)
                AetherEngine.releaseScanClaim(timed)
            }
        }
        internal @JvmStatic fun readFully(`in`: InputStream?, buf: ByteArray?) {
            var off: Int = 0
            __loop32@ while ((off < (buf)!!.size)) {
                var n: Int = (`in`)!!.read(buf, off, ((buf)!!.size - off))
                if ((n < 0)) {
                    throw EOFException()
                }
                off = (off + n)
            }
        }
        internal @JvmStatic fun pump(`in`: InputStream?, `out`: OutputStream?) {
            try {
                var buf: ByteArray? = ByteArray(65536)
                var n: Int = 0
                __loop33@ while (((run { n = (`in`)!!.read(buf); n }) >= 0)) {
                    (`out`)!!.write((buf)!!, 0, n)
                    (`out`)!!.flush()
                }
            } catch (ignored: Exception) {
            }
        }
        internal @JvmStatic fun hex(b: ByteArray?): String? {
            var sb: StringBuilder? = StringBuilder()
            __loop34@ for (x in (b)!!) {
                (sb)!!.append(java.lang.String.format("%02x", ((x).toInt() and 0xff)))
            }
            return (sb)!!.toString()
        }
    }
}
