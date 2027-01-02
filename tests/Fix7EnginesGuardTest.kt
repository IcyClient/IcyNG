package com.ali.icyng

import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket

/** vc33000 fix7 guards, slice C: Aether/Hysteria1/gateway
 *  engines (N1/N2/N3/N6/N7/N8/N9/N10 + Hy1 log-scrub
 *  residual). Source guards plus pure/loopback functional
 *  checks; synthetic data only, no engine process, shipped
 *  binary execution, real config or phone proof claimed. */
object Fix7EnginesGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }
    private fun src(path: String): String =
        try { File(path).readText() } catch (e: Exception) { "" }

    private fun hy1Profile(k: String, v: String): Profile {
        val p = Profile()
        p.protocol = "hysteria"
        p.address = "example.com"
        p.port = 443
        p.params!!.put(k, v)
        return p
    }

    @JvmStatic fun main(args: Array<String?>?) {
        val ae = src(
            "app/src/main/java/com/ali/icyng/AetherEngine.kt")
        val hy1 = src(
            "app/src/main/java/com/ali/icyng/Hysteria1Engine.kt")
        val gw = src(
            "app/src/main/java/com/ali/icyng/EngineSocksGateway.kt")

        // ---- N1: listFiles() null is the named verdict,
        // never a throw; dead null check is gone.
        check("n1-dead-null-check-gone",
            !ae.contains("if ((files == null))") &&
                ae.contains(
                    "val files: Array<File?> = " +
                        "(stateDir)!!.listFiles()\n" +
                        "                ?: return " +
                        "\"warp-identity-missing\""))
        run {
            val kp = X25519.generate()!!
            val p = Profile()
            p.protocol = "aether"
            p.params!!.put("privateKey", kp.privateKeyB64())
            p.params!!.put("publicKey", kp.publicKeyB64())
            val base = File(System.getProperty("java.io.tmpdir"),
                "fix7-n1-" + System.nanoTime())
            // Nonexistent directory: listFiles() == null.
            val missing = File(base, "does-not-exist")
            check("n1-nonexistent-dir-named",
                AetherEngine.applyWarpKeys(missing, p) ==
                    "warp-identity-missing")
            // Unreadable directory (chmod 000 equivalent):
            // listFiles() == null for a non-root user. When
            // running as root the dir stays readable and
            // empty, which is the same named verdict; the
            // precondition is reported, not faked.
            val dir = File(base, "unreadable")
            dir.mkdirs()
            try {
                dir.setReadable(false, false)
                dir.setWritable(false, false)
                dir.setExecutable(false, false)
                val listNull = dir.listFiles() == null
                if (!listNull) {
                    println("  n1 unreadable-dir precondition " +
                        "unavailable (root?): listFiles() " +
                        "non-null, verdict still checked")
                }
                check("n1-unreadable-dir-named",
                    AetherEngine.applyWarpKeys(dir, p) ==
                        "warp-identity-missing")
            } finally {
                dir.setReadable(true, true)
                dir.setWritable(true, true)
                dir.setExecutable(true, true)
                dir.delete()
                base.delete()
            }
        }

        // ---- N2: Aether log sink isolated per line.
        check("n2-sink-isolated",
            ae.contains("fix7 N2") &&
                ae.contains("try {\n" +
                    "                                    " +
                    "(sink)!!.log(clean)\n" +
                    "                                } " +
                    "catch (ignored: Throwable)"))

        // ---- N3: stop(): Boolean, true only on confirmed
        // death; nothing tracked stops clean.
        check("n3-stop-boolean-contract",
            ae.contains("open fun stop(): Boolean") &&
                ae.contains("fix7 N3 contract") &&
                ae.contains("return cleanupAfterConfirmedDeath()") &&
                ae.contains("return true") &&
                ae.contains("return false"))
        check("n3-stop-nothing-tracked-true",
            AetherEngine().stop())

        // ---- N9: probe before unlink; live listener
        // retains everything and cleanup reports false;
        // reaper re-probes instead of declaring cleanup.
        run {
            val start = ae.indexOf(
                "private fun cleanupAfterConfirmedDeath()")
            val body = if (start >= 0)
                ae.substring(start, minOf(ae.length,
                    start + 6000)) else ""
            val probeIdx = body.indexOf(
                "UnixSocket.accepts(tcpPath, 250)")
            val unlinkIdx = body.indexOf(".delete()")
            check("n9-probe-before-unlink",
                start >= 0 && probeIdx >= 0 &&
                    unlinkIdx > probeIdx &&
                    body.contains("return false") &&
                    body.contains("still accepts on") &&
                    ae.contains("done =\n" +
                        "                                    " +
                        "cleanupAfterConfirmedDeath()") &&
                    ae.contains("if (done) return@__lam20"))
        }

        // ---- N10: identity tmp created empty, restricted
        // owner-only with checked results BEFORE key bytes.
        run {
            val start = ae.indexOf("fix7 N10")
            val seg = if (start >= 0)
                ae.substring(start, minOf(ae.length,
                    start + 3000)) else ""
            check("n10-tmp-checked-before-write",
                start >= 0 &&
                    seg.indexOf("createNewFile()") in
                        0 until seg.indexOf(
                            "java.io.FileOutputStream(tmp)") &&
                    seg.contains(
                        "(tmp)!!.setExecutable(false, false)") &&
                    seg.contains("val restricted: Boolean =") &&
                    seg.contains(
                        "warp identity tmp not owner-only") &&
                    seg.indexOf("not owner-only") <
                        seg.indexOf("(fos)!!.write("))
        }
        run {
            // Functional: apply to a synthetic identity;
            // tmp is gone, key landed, result file is not
            // executable and is owner-readable/writable.
            val kp = X25519.generate()!!
            val p = Profile()
            p.protocol = "aether"
            p.params!!.put("privateKey", kp.privateKeyB64())
            p.params!!.put("publicKey", kp.publicKeyB64())
            val dir = File(System.getProperty("java.io.tmpdir"),
                "fix7-n10-" + System.nanoTime())
            dir.mkdirs()
            try {
                val idf = File(dir, "config")
                idf.writeText(
                    "wg_private_key = \"" +
                        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
                        "AAAAAAAAAAA=\"\n" +
                        "wg_peer_public_key = \"" +
                        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
                        "AAAAAAAAAAA=\"\n")
                val err = AetherEngine.applyWarpKeys(dir, p)
                var posixOwnerOnly = true
                try {
                    val perms = java.nio.file.Files
                        .getPosixFilePermissions(idf.toPath())
                    posixOwnerOnly = perms.none {
                        it.name.startsWith("GROUP_") ||
                            it.name.startsWith("OTHERS_") ||
                            it.name == "OWNER_EXECUTE"
                    }
                } catch (ignored: Throwable) {
                    // Non-POSIX fs: source guard above is
                    // the evidence; do not fake a pass on
                    // permissions we cannot read.
                    println("  n10 posix perms unreadable, " +
                        "skipped")
                }
                check("n10-apply-owner-only-functional",
                    err.isNullOrEmpty() &&
                        idf.readText().contains(
                            kp.privateKeyB64() ?: "") &&
                        !File(dir, "config.tmp").exists() &&
                        !idf.canExecute() && idf.canRead() &&
                        idf.canWrite() && posixOwnerOnly)
            } finally {
                dir.listFiles()?.forEach { it.delete() }
                dir.delete()
            }
        }

        // ---- N6: canonical deny-list, every spelling.
        run {
            var allDenied = true
            for (k in listOf(
                    "utls_fingerprint", "utls-fingerprint",
                    "UTLS_FINGERPRINT", "utlsFingerprint",
                    "pinned_peer_cert_sha256",
                    "pinned-peer-cert-sha256",
                    "pinnedPeerCertSha256",
                    "certificate-public-key-sha256",
                    "certificate_public_key_sha256",
                    "certificatePublicKeySha256",
                    "ca_file", "cafile", "ca-file", "CA_FILE",
                    "caFile", "hop-interval", "hop_interval",
                    "hopInterval", "HOP-INTERVAL",
                    "pin-sha256", "pin_sha256", "spki-sha256",
                    "pinSPKI", "SPKISHA256", "fp", "fingerprint",
                    "utls", "mport", "ports", "pin", "pcs")) {
                val v = Hysteria1Engine.validateProfile(
                    hy1Profile(k, "synthetic-value"))
                if (!v.startsWith("unsupported:hysteria1-")) {
                    allDenied = false
                    println("  N6 not denied: $k -> $v")
                }
            }
            check("n6-canonical-deny-all-spellings", allDenied)
            var fastDenied = true
            for (k in listOf("FAST_OPEN", "fast-open",
                    "fast_open", "fastOpen", "FastOpen",
                    "FASTOPEN")) {
                val v = Hysteria1Engine.validateProfile(
                    hy1Profile(k, "1"))
                if (v != "unsupported:hysteria1-fast_open") {
                    fastDenied = false
                    println("  N6 fast-open not denied: $k -> $v")
                }
            }
            check("n6-fast-open-variants-denied", fastDenied &&
                Hysteria1Engine.validateProfile(
                    hy1Profile("fast_open", "0")) == "ready" &&
                Hysteria1Engine.validateProfile(
                    hy1Profile("unrelated", "x")) == "ready")
            check("n6-canonicalize-source",
                hy1.contains(".replace(\"-\", \"\")" +
                    ".replace(\"_\", \"\")") &&
                    hy1.contains("\"utlsfingerprint\""))
        }

        // ---- Residual: Hy1 scrub mixed-case percent and
        // JSON unicode spellings.
        run {
            val secret = "a+b/c d\"e"
            val line = "mixed a%2bb%2Fc%20d%22e " +
                "form a%2B%62%2fc+d%22e " +
                "json \\u0061+b/c d\\\"e " +
                "json2 \\u0061\\u002B\\u0062\\u002f" +
                "\\u0063\\u0020\\u0064\\u0022\\u0065 end"
            val clean = Hysteria1Engine.scrubLogLine(
                line, listOf(secret))
            check("hy1-scrub-mixed-percent-json-unicode",
                !clean.contains("a%2b") &&
                    !clean.contains("%2Fc") &&
                    !clean.contains("\\u0061") &&
                    !clean.contains("\\u002B") &&
                    !clean.contains(secret) &&
                    clean.contains("end"))
        }

        // ---- N8: gateway own credential >255 rejected
        // named; 255 bytes (incl. multibyte) accepted.
        run {
            fun startError(user: String, pass: String): String {
                return try {
                    val g = EngineSocksGateway(9, user, pass)
                    g.start()
                    g.stop()
                    ""
                } catch (e: IllegalArgumentException) {
                    e.message ?: ""
                }
            }
            check("n8-own-credential-too-long",
                startError("u".repeat(256), "x")
                    .contains("gateway credentials too long") &&
                    startError("u", "p".repeat(256))
                        .contains("gateway credentials too long") &&
                    startError("é".repeat(128), "x")
                        .contains("gateway credentials too long") &&
                    startError("u".repeat(255), "p".repeat(255))
                        .isEmpty() &&
                    startError("", "x")
                        .contains("gateway credentials required"))
        }

        // ---- N7: absolute client handshake deadline.
        check("n7-client-deadline-source",
            gw.contains("val clientDeadlineMs =") &&
                gw.contains("fun armClient()") &&
                gw.contains(
                    "authenticate(cin, cout, deadline,") &&
                gw.contains("readFully(cin, 4) { armClient() }") &&
                gw.contains("arm()\n            val r = " +
                    "inp.read(buf, off, n - off)"))
        run {
            // Functional slow-loris: trickle greeting/auth
            // bytes every 1.2s. Per-read timeouts (old)
            // would keep this alive past 9s; the absolute
            // 10s absolute deadline must close it.
            val upstream = ServerSocket(0, 1,
                InetAddress.getByName("127.0.0.1"))
            val gateway = EngineSocksGateway(
                upstream.localPort, "icyng", "session-secret")
            gateway.start()
            var closedByDeadline = false
            var elapsedMs = 0L
            try {
                val s = Socket("127.0.0.1", gateway.port)
                s.soTimeout = 14000
                val t0 = System.currentTimeMillis()
                try {
                    val out = s.getOutputStream()
                    // VER, NMETHODS, method 0x02, auth VER,
                    // ULEN -- one byte per 1.2s, then stall.
                    for (b in byteArrayOf(5, 1, 2, 1, 5)) {
                        out.write(byteArrayOf(b))
                        out.flush()
                        Thread.sleep(1200)
                    }
                    val inp = s.getInputStream()
                    val buf = ByteArray(64)
                    while (true) {
                        val n = inp.read(buf)
                        if (n < 0) {
                            closedByDeadline = true
                            break
                        }
                    }
                } catch (ignored: Exception) {
                    // Reset/timeout on our side after the
                    // server close also proves closure, as
                    // long as it happened near the deadline
                    // (checked below), not at our 4s read
                    // timeout stacked on the trickle.
                    closedByDeadline = true
                } finally {
                    elapsedMs = System.currentTimeMillis() - t0
                    try { s.close() } catch (ignored: Exception) {}
                }
            } finally {
                gateway.stop()
                upstream.close()
            }
            println("  n7 slow-loris elapsedMs=$elapsedMs")
            check("n7-slow-loris-absolute-deadline",
                closedByDeadline && elapsedMs in 9000..14000)
        }

        // ---- Preserve: no --tor* ever in Aether args.
        check("preserve-no-tor-args", !ae.contains("--tor"))

        println("Fix7EnginesGuardTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
