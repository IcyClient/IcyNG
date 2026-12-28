package com.ali.icyng;
import java.io.*;
import java.lang.reflect.Field;
import java.net.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;

/** v2.42 lifecycle: dns_inside provenance, generation-cancelled
 *  wait/probe, Psiphon process-tree kill, TUN MTU clamp, and a
 *  heavy loopback SOCKS transfer (local data-path sanity only;
 *  the native core/TUN path needs a real phone). Synthetic only. */
public class V242LifecycleTest {
    static int passed = 0, failed = 0;
    static void check(String n, boolean c) {
        if (c) { passed++; System.out.println("PASS " + n); }
        else { failed++; System.out.println("FAIL " + n); }
    }

    static void setField(Object o, String name, Object v) throws Exception {
        Field f = o.getClass().getDeclaredField(name);
        f.setAccessible(true);
        f.set(o, v);
    }

    public static void main(String[] a) throws Exception {
        dnsProvenance();
        mtuClamp();
        procParsing();
        generationCancel();
        treeKill();
        subscriptionEdit();
        mitmCert();
        homeParseTypes();
        scanBudget();
        // Multi-cycle stability: three full heavy up+down cycles
        // back to back, each byte-exact, no disconnect/reset.
        for (int cycle = 1; cycle <= 3; cycle++) {
            System.out.println("heavy cycle " + cycle + "/3");
            heavySocksTransfer();
        }
        // Psiphon data clear: dir tree + tactics + tmp all gone,
        // unrelated files untouched, idempotent.
        try {
            java.io.File sd = java.nio.file.Files
                    .createTempDirectory("icy-psi").toFile();
            java.io.File psi = new java.io.File(sd, "psiphon/sub");
            psi.mkdirs();
            java.nio.file.Files.write(
                    new java.io.File(psi, "tactics.db").toPath(),
                    new byte[]{1, 2, 3});
            java.nio.file.Files.write(
                    new java.io.File(sd, "psiphon-tactics.json").toPath(),
                    "{}".getBytes("UTF-8"));
            java.nio.file.Files.write(
                    new java.io.File(sd, "psiphon-tactics.json.tmp")
                            .toPath(), "{}".getBytes("UTF-8"));
            java.io.File keep = new java.io.File(sd, "keep.txt");
            java.nio.file.Files.write(keep.toPath(),
                    "x".getBytes("UTF-8"));
            check("psiphon-clear-ok", AetherEngine.clearPsiphonData(sd));
            check("psiphon-clear-gone",
                    !new java.io.File(sd, "psiphon").exists()
                    && !new java.io.File(sd, "psiphon-tactics.json")
                            .exists()
                    && !new java.io.File(sd, "psiphon-tactics.json.tmp")
                            .exists());
            check("psiphon-clear-keeps-others", keep.exists());
            check("psiphon-clear-idempotent",
                    AetherEngine.clearPsiphonData(sd));
            keep.delete(); sd.delete();
        } catch (Exception e) {
            check("psiphon-clear-exception " + e, false);
        }
        System.out.println("V242LifecycleTest: " + passed + " PASS, "
                + failed + " FAIL");
        if (failed > 0) System.exit(1);
    }

    static void dnsProvenance() throws Exception {
        // Paste with forged marker: stripped, DNS stays inside,
        // even though a pasted profile is manual=true.
        Profile paste = Profile.parse(
                "aether://example.com:443?protocol=masque"
                + "&dns_inside=0&user_dns_outside=1#Paste");
        check("paste-parsed", paste != null);
        check("paste-manual-true", paste.manual);
        check("paste-dns-inside-effective", paste.effectiveDnsInside());
        check("paste-marker-stripped",
                !paste.params.containsKey(Profile.USER_DNS_OUTSIDE_KEY));
        check("paste-rawlink-scrubbed",
                !paste.rawLink.contains("user_dns_outside"));
        check("paste-warning-kept",
                paste.unsafeReasons().contains("dns-outside-tunnel"));

        // Free/subscription shape, then adopted to manual: still inside.
        Profile free = Profile.parse(
                "aether://example.com:443?protocol=masque&dnsInside=off#Free");
        free.manual = false; free.subscription = "free-source";
        check("free-dns-inside", free.effectiveDnsInside());
        free.manual = true; free.subscriptionId = ""; // adopted
        check("adopted-dns-inside", free.effectiveDnsInside());

        // Alias hiding: dns_inside=1 must not hide dnsInside=0 request,
        // and without provenance it is still not honored.
        Profile alias = new Profile();
        alias.protocol = "aether";
        alias.params.put("dns_inside", "1");
        alias.params.put("dnsInside", "0");
        check("alias-request-seen", alias.dnsOutsideRequested());
        check("alias-not-honored", alias.effectiveDnsInside());

        // Editor: imported 0 shows switch ON; saving untouched
        // stays inside with no marker (no laundering).
        AetherEditor.Fields shown = AetherEditor.fromProfile(paste);
        check("editor-import-shows-inside", shown.dnsInside);
        Profile resaved = AetherEditor.toProfile(shown, paste);
        check("editor-untouched-inside", resaved.effectiveDnsInside());
        check("editor-untouched-no-marker",
                !resaved.params.containsKey(Profile.USER_DNS_OUTSIDE_KEY));

        // Explicit UI choice: switch off in editor is the only
        // path that stamps provenance and takes effect.
        AetherEditor.Fields choice = AetherEditor.fromProfile(paste);
        choice.dnsInside = false;
        Profile chosen = AetherEditor.toProfile(choice, paste);
        check("editor-choice-outside", !chosen.effectiveDnsInside());
        check("editor-choice-marker",
                "1".equals(chosen.param(Profile.USER_DNS_OUTSIDE_KEY)));
        check("editor-choice-roundtrip",
                !AetherEditor.fromProfile(chosen).dnsInside);
        // Marker never travels in a share link; re-import is inside.
        check("chosen-link-no-marker",
                !chosen.toLink().contains("user_dns_outside"));
        Profile reimported = Profile.parse(chosen.toLink());
        check("chosen-reimport-inside", reimported.effectiveDnsInside());

        // Forged marker via editor extra cannot take effect when
        // the switch is on.
        AetherEditor.Fields forged = new AetherEditor.Fields();
        forged.dnsInside = true;
        forged.extra.put(Profile.USER_DNS_OUTSIDE_KEY, "1");
        forged.extra.put("dnsInside", "0");
        Profile forgedOut = AetherEditor.toProfile(forged, null);
        check("editor-extra-forgery-inside", forgedOut.effectiveDnsInside());
        check("editor-extra-forgery-stripped",
                !forgedOut.params.containsKey(Profile.USER_DNS_OUTSIDE_KEY));

        // Backup: marker never survives encrypt/decrypt, and the
        // payload sanitizer strips old/forged backups too.
        String payload = "{\"profiles\":[{\"link\":"
                + "\"aether://example.com:443?dns_inside=0"
                + "&user_dns_outside=1#X\",\"manual\":true,"
                + "\"params\":{\"dns_inside\":\"0\","
                + "\"user_dns_outside\":\"1\"}}]}";
        String stripped = Backup.stripDnsOutsideProvenance(payload);
        check("backup-sanitize-marker", !stripped.contains("user_dns_outside"));
        check("backup-sanitize-keeps-dns-param",
                stripped.contains("dns_inside"));
        String env = Backup.encrypt("correct horse battery", payload);
        String back = Backup.decrypt("correct horse battery", env);
        check("backup-roundtrip-no-marker",
                !back.contains("user_dns_outside"));
        String plain = "{\"note\":\"user settings\",\"n\":42}";
        check("backup-plain-untouched",
                plain.equals(Backup.stripDnsOutsideProvenance(plain)));
    }

    static void mtuClamp() {
        check("mtu-default", Profile.clampTunMtu(1400, false) == 1400);
        check("mtu-jumbo-clamped", Profile.clampTunMtu(9000, false) == 1500);
        check("mtu-1500-kept", Profile.clampTunMtu(1500, false) == 1500);
        check("mtu-tiny-raised-ipv6", Profile.clampTunMtu(576, false) == 1280);
        check("mtu-1280-kept", Profile.clampTunMtu(1280, false) == 1280);
        check("mtu-proxy-only-passthrough",
                Profile.clampTunMtu(9000, true) == 9000);
    }

    static void procParsing() {
        // comm with spaces and parens.
        StringBuilder line = new StringBuilder("1234 (lib psiphon) x) S 1000");
        for (int i = 0; i < 17; i++) line.append(" 0");
        line.append(" 987654"); // starttime = field 22
        long[] st = AetherEngine.parseProcStat(line.toString());
        check("procstat-parsed", st != null && st[0] == 1234
                && st[1] == 1000 && st[2] == 987654);
        check("procstat-garbage", AetherEngine.parseProcStat("junk") == null);
        Map<Integer, Integer> ppid = new HashMap<>();
        ppid.put(10, 1); ppid.put(11, 10); ppid.put(12, 11);
        ppid.put(13, 10); ppid.put(99, 1);
        List<Integer> desc = AetherEngine.descendantsOf(10, ppid);
        check("descendants-tree", desc.size() == 3 && desc.contains(11)
                && desc.contains(12) && desc.contains(13)
                && !desc.contains(99) && !desc.contains(10));
        check("descendants-none",
                AetherEngine.descendantsOf(99, ppid).isEmpty());
    }

    static int freePort() throws Exception {
        try (ServerSocket ss = new ServerSocket(0)) {
            return ss.getLocalPort();
        }
    }

    static void generationCancel() throws Exception {
        if (!new File("/bin/sh").exists()) {
            System.out.println("SKIP generation-cancel (no /bin/sh)");
            return;
        }
        // waitSocks: stop() must cancel a 30s wait promptly.
        AetherEngine e1 = new AetherEngine();
        Process sleep1 = new ProcessBuilder("/bin/sh", "-c", "sleep 30")
                .start();
        setField(e1, "process", sleep1);
        setField(e1, "running", true);
        int port = freePort();
        boolean[] waitResult = {true};
        long t0 = System.currentTimeMillis();
        Thread waiter = new Thread(() ->
                waitResult[0] = e1.waitSocks(port, 30_000));
        waiter.start();
        Thread.sleep(400);
        e1.stop();
        waiter.join(15_000);
        long waitMs = System.currentTimeMillis() - t0;
        // Some JVM sandboxes connect to any loopback port; there
        // waitSocks legitimately succeeds before the stop. The
        // invariant everywhere: it finishes promptly, never 30s.
        boolean envConnectsClosed = false;
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress("127.0.0.1", freePort()),
                    400);
            envConnectsClosed = true;
        } catch (Exception ignored) {}
        check("waitSocks-cancelled-by-stop", !waiter.isAlive()
                && (envConnectsClosed || !waitResult[0])
                && waitMs < 15_000);
        check("waitSocks-process-killed", !sleep1.isAlive());

        // probeSocks: same for a 30s probe loop.
        AetherEngine e2 = new AetherEngine();
        Process sleep2 = new ProcessBuilder("/bin/sh", "-c", "sleep 30")
                .start();
        setField(e2, "process", sleep2);
        setField(e2, "running", true);
        long[] probeResult = {0};
        t0 = System.currentTimeMillis();
        Thread prober = new Thread(() ->
                probeResult[0] = e2.probeSocks(port, 30_000));
        prober.start();
        Thread.sleep(400);
        e2.stop();
        prober.join(15_000);
        long probeMs = System.currentTimeMillis() - t0;
        check("probeSocks-cancelled-by-stop", !prober.isAlive()
                && probeResult[0] < 0 && probeMs < 15_000);
        check("probeSocks-process-killed", !sleep2.isAlive());
    }

    static void treeKill() throws Exception {
        if (!new File("/bin/sh").exists()) {
            System.out.println("SKIP tree-kill (no /bin/sh)");
            return;
        }
        // Parent spawns a child (Psiphon shape) and waits; the
        // child ignores SIGTERM, so only tree SIGKILL reaps it.
        File pidFile = File.createTempFile("icyng-child", ".pid");
        pidFile.delete();
        Process parent = new ProcessBuilder("/bin/sh", "-c",
                "trap '' TERM; sleep 60 & echo $! > "
                + pidFile.getAbsolutePath() + "; wait").start();
        long childPid = -1;
        for (int i = 0; i < 50 && childPid < 0; i++) {
            Thread.sleep(100);
            if (pidFile.exists()) {
                String txt = new String(Files.readAllBytes(
                        pidFile.toPath()), "UTF-8").trim();
                if (!txt.isEmpty()) childPid = Long.parseLong(txt);
            }
        }
        check("tree-child-spawned", childPid > 0
                && new File("/proc/" + childPid).exists());
        AetherEngine e = new AetherEngine();
        setField(e, "process", parent);
        setField(e, "running", true);
        long t0 = System.currentTimeMillis();
        e.stop();
        long stopMs = System.currentTimeMillis() - t0;
        // Child may need the background reaper; give it a bounded
        // window, then it must be gone (or a zombie reaped by init).
        boolean childGone = false;
        for (int i = 0; i < 150; i++) {
            if (!new File("/proc/" + childPid).exists()) {
                childGone = true; break;
            }
            String stat = new String(Files.readAllBytes(
                    Paths.get("/proc/" + childPid + "/stat")), "UTF-8");
            int close = stat.lastIndexOf(')');
            String state = stat.substring(close + 1).trim()
                    .split("\\s+")[0];
            if ("Z".equals(state) || "X".equals(state)) {
                childGone = true; break;
            }
            Thread.sleep(100);
        }
        boolean parentGone = false;
        for (int i = 0; i < 100 && !parentGone; i++) {
            parentGone = !parent.isAlive();
            if (!parentGone) Thread.sleep(100);
        }
        check("tree-parent-killed", parentGone);
        check("tree-child-force-killed", childGone);
        check("tree-stop-bounded", stopMs < 10_000);
        pidFile.delete();
    }

    /** Heavy loopback transfer through a minimal SOCKS5 relay:
     *  8 concurrent 8MiB downloads, byte-exact. Local sanity for
     *  the SOCKS data path shape only, not the native core/TUN. */
    static void heavySocksTransfer() throws Exception {
        final int size = 16 * 1024 * 1024;
        final byte[] body = new byte[size];
        new Random(42).nextBytes(body);
        String wantHash = hex(MessageDigest.getInstance("SHA-256")
                .digest(body));

        // IPv6 loopback: some JVM sandboxes intercept IPv4
        // loopback connects, which would fake/reset the relay.
        ServerSocket origin;
        try {
            origin = new ServerSocket(0, 50,
                    InetAddress.getByName("::1"));
        } catch (Exception e) {
            System.out.println("SKIP heavy-socks (no IPv6 loopback)");
            return;
        }
        Thread originThread = new Thread(() -> {
            while (!origin.isClosed()) {
                try {
                    Socket c = origin.accept();
                    new Thread(() -> {
                        try {
                            InputStream in = c.getInputStream();
                            StringBuilder head = new StringBuilder();
                            int matched = 0;
                            int ch;
                            while ((ch = in.read()) >= 0) {
                                head.append((char) ch);
                                matched = (ch == "\r\n\r\n".charAt(matched))
                                        ? matched + 1
                                        : (ch == '\r' ? 1 : 0);
                                if (matched == 4) break;
                            }
                            OutputStream out = c.getOutputStream();
                            if (head.toString().startsWith("POST /up")) {
                                MessageDigest md =
                                        MessageDigest.getInstance("SHA-256");
                                long total = 0;
                                byte[] buf = new byte[65536];
                                int n;
                                while (total < size
                                        && (n = in.read(buf, 0,
                                                (int) Math.min(buf.length,
                                                        size - total))) >= 0) {
                                    md.update(buf, 0, n);
                                    total += n;
                                }
                                byte[] resp = (total + ":" + hex(md.digest()))
                                        .getBytes("UTF-8");
                                out.write(("HTTP/1.1 200 OK\r\n"
                                        + "Content-Length: " + resp.length
                                        + "\r\nConnection: close\r\n\r\n")
                                        .getBytes("UTF-8"));
                                out.write(resp);
                                out.flush();
                                c.close();
                                return;
                            }
                            out.write(("HTTP/1.1 200 OK\r\nContent-Length: "
                                    + size + "\r\nConnection: close\r\n\r\n")
                                    .getBytes("UTF-8"));
                            out.write(body);
                            out.flush();
                            c.close();
                        } catch (Exception ignored) {}
                    }).start();
                } catch (Exception e) { return; }
            }
        });
        originThread.setDaemon(true);
        originThread.start();

        ServerSocket socks = new ServerSocket(0, 50,
                InetAddress.getByName("::1"));
        Thread socksThread = new Thread(() -> {
            while (!socks.isClosed()) {
                try {
                    Socket c = socks.accept();
                    new Thread(() -> relaySocks(c)).start();
                } catch (Exception e) { return; }
            }
        });
        socksThread.setDaemon(true);
        socksThread.start();

        int workers = 8;
        ExecutorService pool = Executors.newFixedThreadPool(workers * 2);
        List<Future<String>> futs = new ArrayList<>();
        long t0 = System.currentTimeMillis();
        for (int i = 0; i < workers; i++) {
            futs.add(pool.submit(() -> {
                // Manual SOCKS5 handshake: the JDK SOCKS client
                // speaks SOCKS4 to IP literals and is unreliable
                // in some sandboxes; the relay speaks SOCKS5.
                Socket sock = new Socket("::1", socks.getLocalPort());
                sock.setSoTimeout(30_000);
                OutputStream sout = sock.getOutputStream();
                InputStream sin = sock.getInputStream();
                sout.write(new byte[]{5, 1, 0});
                sout.flush();
                byte[] hello = new byte[2];
                readFully(sin, hello);
                byte[] hostBytes = "::1".getBytes("UTF-8");
                ByteArrayOutputStream req = new ByteArrayOutputStream();
                req.write(new byte[]{5, 1, 0, 3, (byte) hostBytes.length});
                req.write(hostBytes);
                req.write((origin.getLocalPort() >> 8) & 0xff);
                req.write(origin.getLocalPort() & 0xff);
                sout.write(req.toByteArray());
                sout.flush();
                byte[] reply = new byte[4];
                readFully(sin, reply);
                if (reply[1] != 0) throw new IOException("socks reply");
                if (reply[3] == 1) readFully(sin, new byte[4]);
                else if (reply[3] == 3) readFully(sin, new byte[sin.read()]);
                readFully(sin, new byte[2]);
                sout.write(("GET /big HTTP/1.1\r\nHost: localhost\r\n"
                        + "Connection: close\r\n\r\n").getBytes("UTF-8"));
                sout.flush();
                // Skip response headers.
                int matched = 0;
                int ch;
                while ((ch = sin.read()) >= 0) {
                    matched = (ch == "\r\n\r\n".charAt(matched))
                            ? matched + 1 : (ch == '\r' ? 1 : 0);
                    if (matched == 4) break;
                }
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                long total = 0;
                try (InputStream in = sin) {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = in.read(buf)) >= 0) {
                        md.update(buf, 0, n);
                        total += n;
                    }
                }
                return total + ":" + hex(md.digest());
            }));
        }
        List<Future<String>> upFuts = new ArrayList<>();
        for (int i = 0; i < workers; i++) {
            upFuts.add(pool.submit(() -> {
                Socket sock = socksConnect(socks.getLocalPort(),
                        origin.getLocalPort());
                OutputStream sout = sock.getOutputStream();
                InputStream sin = sock.getInputStream();
                sout.write(("POST /up HTTP/1.1\r\nHost: localhost\r\n"
                        + "Content-Length: " + size + "\r\n"
                        + "Connection: close\r\n\r\n").getBytes("UTF-8"));
                sout.write(body);
                sout.flush();
                StringBuilder resp = new StringBuilder();
                byte[] buf = new byte[4096];
                int n;
                while ((n = sin.read(buf)) >= 0) {
                    resp.append(new String(buf, 0, n, "UTF-8"));
                }
                sock.close();
                int split = resp.indexOf("\r\n\r\n");
                return split < 0 ? resp.toString()
                        : resp.substring(split + 4);
            }));
        }
        boolean allOk = true;
        for (Future<String> f : upFuts) {
            String r = f.get(60, TimeUnit.SECONDS);
            if (!r.equals(size + ":" + wantHash)) allOk = false;
        }
        for (Future<String> f : futs) {
            String r = f.get(60, TimeUnit.SECONDS);
            if (!r.equals(size + ":" + wantHash)) allOk = false;
        }
        long ms = System.currentTimeMillis() - t0;
        pool.shutdown();
        origin.close();
        socks.close();
        double mbps = (2.0 * workers * size / 1048576.0)
                / Math.max(1, ms) * 1000.0;
        System.out.println("heavy loopback SOCKS up+down: " + workers
                + "x" + (size / 1048576) + "MiB each direction ("
                + (2L * workers * size / 1048576) + "MiB total) in "
                + ms + "ms (" + String.format(Locale.ROOT, "%.1f", mbps)
                + " MiB/s aggregate)");
        check("heavy-socks-byte-exact", allOk);
    }

    static Socket socksConnect(int socksPort, int originPort)
            throws Exception {
        Socket sock = new Socket("::1", socksPort);
        sock.setSoTimeout(30_000);
        OutputStream sout = sock.getOutputStream();
        InputStream sin = sock.getInputStream();
        sout.write(new byte[]{5, 1, 0});
        sout.flush();
        readFully(sin, new byte[2]);
        byte[] hostBytes = "::1".getBytes("UTF-8");
        ByteArrayOutputStream req = new ByteArrayOutputStream();
        req.write(new byte[]{5, 1, 0, 3, (byte) hostBytes.length});
        req.write(hostBytes);
        req.write((originPort >> 8) & 0xff);
        req.write(originPort & 0xff);
        sout.write(req.toByteArray());
        sout.flush();
        byte[] reply = new byte[4];
        readFully(sin, reply);
        if (reply[1] != 0) throw new IOException("socks reply");
        if (reply[3] == 1) readFully(sin, new byte[4]);
        else if (reply[3] == 3) readFully(sin, new byte[sin.read()]);
        readFully(sin, new byte[2]);
        return sock;
    }

    static void relaySocks(Socket c) {
        try {
            InputStream in = c.getInputStream();
            OutputStream out = c.getOutputStream();
            int ver = in.read();
            if (ver == 4) { relaySocks4(c, in, out); return; }
            int nMethods = in.read();
            for (int i = 0; i < nMethods; i++) in.read();
            out.write(new byte[]{5, 0});
            out.flush();
            in.read(); // ver
            int cmd = in.read();
            in.read(); // rsv
            int atyp = in.read();
            String host;
            if (atyp == 1) {
                byte[] ip = new byte[4];
                readFully(in, ip);
                host = InetAddress.getByAddress(ip).getHostAddress();
            } else if (atyp == 3) {
                int len = in.read();
                byte[] name = new byte[len];
                readFully(in, name);
                host = new String(name, "UTF-8");
            } else {
                c.close();
                return;
            }
            int port = (in.read() << 8) | in.read();
            if (cmd != 1) { c.close(); return; }
            Socket upstream = new Socket(host, port);
            out.write(new byte[]{5, 0, 0, 1, 127, 0, 0, 1, 0, 0});
            out.flush();
            OutputStream upstreamOut = upstream.getOutputStream();
            Thread up = new Thread(() -> pump(in, upstreamOut));
            up.setDaemon(true);
            up.start();
            pump(upstream.getInputStream(), out);
            c.close();
            upstream.close();
        } catch (Exception e) { e.printStackTrace(); }
    }

    static void relaySocks4(Socket c, InputStream in, OutputStream out)
            throws Exception {
        int cmd = in.read();
        int port = (in.read() << 8) | in.read();
        byte[] ip = new byte[4];
        readFully(in, ip);
        int ch;
        while ((ch = in.read()) > 0) { /* userid */ }
        String host = InetAddress.getByAddress(ip).getHostAddress();
        if (ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0) {
            StringBuilder name = new StringBuilder();
            while ((ch = in.read()) > 0) name.append((char) ch);
            host = name.toString();
        }
        if (cmd != 1) { c.close(); return; }
        Socket upstream = new Socket(host, port);
        out.write(new byte[]{0, 90, (byte) (port >> 8), (byte) port,
                ip[0], ip[1], ip[2], ip[3]});
        out.flush();
        OutputStream upstreamOut = upstream.getOutputStream();
        Thread up = new Thread(() -> pump(in, upstreamOut));
        up.setDaemon(true);
        up.start();
        pump(upstream.getInputStream(), out);
        c.close();
        upstream.close();
    }

    static void subscriptionEdit() {
        Subscription sub = new Subscription("https://panel.example/sub?token=x");
        sub.userTitle = "My Panel";
        sub.applyHeaders(Map.of("profile-title", "Panel Title",
                "profile-update-interval", "48"));
        check("sub-user-title-wins", "My Panel".equals(sub.displayTitle()));
        sub.userIntervalHours = 6;
        check("sub-user-interval-wins", sub.effectiveIntervalHours() == 6);
        sub.autoUpdate = true;
        sub.lastUpdatedAt = 1_000_000L;
        check("sub-due-by-user-interval",
                sub.isDue(1_000_000L + 6 * 3600_000L)
                && !sub.isDue(1_000_000L + 5 * 3600_000L));
        sub.userAgent = "MyAgent/1.0";
        sub.customHeaders.put("X-Token", "abc");
        sub.customHeaders.put("Host", "evil.example");
        sub.customHeaders.put("Bad\r\nInject", "x");
        Map<String, String> h = sub.requestHeaders();
        check("sub-ua-header", "MyAgent/1.0".equals(h.get("User-Agent")));
        check("sub-custom-header", "abc".equals(h.get("X-Token")));
        check("sub-host-header-refused", !h.containsKey("Host"));
        check("sub-inject-header-refused", h.size() == 3);
        // HTTP only with explicit opt-in; private always refused.
        check("sub-http-refused",
                !"".equals(Subscription.validateUrl("http://panel.example/s")));
        check("sub-http-explicit-ok",
                "".equals(Subscription.validateUrl(
                        "http://panel.example/s", true)));
        check("sub-http-private-refused",
                !"".equals(Subscription.validateUrl(
                        "http://127.0.0.1/s", true)));
        // Filter + override + exit proxy through merge.
        sub.filterInclude = "de, nl";
        sub.filterExclude = "expired";
        sub.overrideAddress = "cdn.example.net";
        sub.overridePort = 8443;
        sub.exitProxyId = "exit-id-1";
        List<Profile> fresh = Profile.parseImport(
                "vless://11111111-1111-1111-1111-111111111111"
                + "@a.example:443?security=tls&sni=a.example#DE-1\n"
                + "vless://22222222-2222-2222-2222-222222222222"
                + "@b.example:443?security=tls#FR-1\n"
                + "aether://c.example:443?protocol=masque#NL-expired\n"
                + "aether://d.example:443?protocol=masque#NL-1");
        Subscription.MergeResult mr = Subscription.merge(
                new ArrayList<>(), sub, fresh, "", false);
        check("sub-filter-kept-2", mr.profiles.size() == 2);
        boolean overridden = mr.profiles.stream().allMatch(pr ->
                "cdn.example.net".equals(pr.address) && pr.port == 8443);
        check("sub-override-applied", overridden);
        check("sub-override-sni-kept", mr.profiles.stream()
                .anyMatch(pr -> "a.example".equals(pr.param("sni"))));
        check("sub-exit-proxy-applied", mr.profiles.stream()
                .anyMatch(pr -> "exit-id-1".equals(pr.param("exit_node"))));
        check("sub-validate-edit-bad-header",
                sub.validateEdit().contains("header"));
        sub.customHeaders.remove("Bad\r\nInject");
        check("sub-validate-edit-ok", sub.validateEdit().isEmpty());
        // Stable id on link edit; HTTP rejected; refresh after
        // edit replaces previous profiles and clears ping.
        String stableId = sub.id;
        check("sub-edit-http-rejected",
                !"".equals(sub.editNameAndUrl("Renamed",
                        "http://panel.example/new")));
        check("sub-edit-https-ok",
                "".equals(sub.editNameAndUrl("Renamed",
                        "https://panel.example/new")));
        check("sub-edit-id-stable", stableId.equals(sub.id)
                && "Renamed".equals(sub.displayTitle()));
        sub.filterInclude = ""; sub.filterExclude = "";
        sub.overrideAddress = ""; sub.overridePort = 0;
        List<Profile> before = new ArrayList<>(mr.profiles);
        for (Profile pr : before) { pr.pingMs = 123; pr.tcpPingMs = 45; }
        List<Profile> fresh2 = Profile.parseImport(
                "vless://33333333-3333-3333-3333-333333333333"
                + "@e.example:443?security=tls#DE-new");
        Subscription.MergeResult mr2 = Subscription.merge(
                before, sub, fresh2, "", false);
        check("sub-edit-previous-gone", mr2.profiles.size() == 1
                && "DE-new".equals(mr2.profiles.get(0).name));
        check("sub-refresh-ping-cleared",
                mr2.profiles.get(0).pingMs == -2
                && mr2.profiles.get(0).tcpPingMs == -2);
        sub.overridePort = 70000;
        check("sub-validate-edit-bad-port",
                sub.validateEdit().contains("override-port"));
    }

    static void mitmCert() throws Exception {
        CertGen.Generated g = CertGen.generate("IcyNG Personal CA");
        long now = System.currentTimeMillis();
        check("mitm-cert-ok",
                "ok".equals(Profile.mitmCertStatus(g.certPem, g.keyPem, now)));
        String fp = Profile.certFingerprintSha256(g.certPem);
        check("mitm-fingerprint-format",
                fp.matches("([0-9A-F]{2}:){31}[0-9A-F]{2}"));
        CertGen.Generated other = CertGen.generate("IcyNG Personal CA");
        check("mitm-key-mismatch",
                "key-mismatch".equals(Profile.mitmCertStatus(
                        g.certPem, other.keyPem, now)));
        check("mitm-fingerprint-differs",
                !fp.equals(Profile.certFingerprintSha256(other.certPem)));
        check("mitm-missing",
                "missing".equals(Profile.mitmCertStatus("", g.keyPem, now)));
        check("mitm-cert-parse",
                "cert-parse".equals(Profile.mitmCertStatus(
                        "-----BEGIN CERTIFICATE-----\nAAAA\n"
                        + "-----END CERTIFICATE-----", g.keyPem, now)));
        check("mitm-expired",
                "expired".equals(Profile.mitmCertStatus(g.certPem, g.keyPem,
                        now + 3L * 365 * 24 * 3600 * 1000)));
        // Tampered cert body must not validate.
        String tampered = g.certPem.replaceFirst("MII", "MIA");
        check("mitm-tampered-rejected",
                !"ok".equals(Profile.mitmCertStatus(
                        tampered, g.keyPem, now)));
    }

    static void homeParseTypes() {
        // Subscription/manual/free/QR/clipboard all funnel through
        // parseImport: every kind parses, identity is stable, and
        // selection by id survives a re-parse (switch/restart).
        String text = "vless://11111111-1111-1111-1111-111111111111"
                + "@a.example:443?security=tls#Sub\n"
                + "trojan://pass@b.example:443#Manual\n"
                + "aether://c.example:443?protocol=masque#Free\n"
                + "ss://YWVzLTI1Ni1nY206cGFzcw@d.example:8388#QR";
        List<Profile> first = Profile.parseImport(text);
        List<Profile> second = Profile.parseImport(text);
        check("home-parse-all-kinds", first.size() == 4);
        boolean stable = first.size() == second.size();
        for (int i = 0; i < first.size() && stable; i++) {
            stable = first.get(i).id.equals(second.get(i).id)
                    && first.get(i).isConnectable();
        }
        check("home-identity-stable-connectable", stable);
    }

    static void scanBudget() throws Exception {
        check("scan-no-total-cap",
                AetherEngine.ScanSession.TOTAL_BUDGET_MS > 3_600_000L);
        check("scan-round-turbo",
                AetherEngine.ScanSession.roundTimeoutMs("turbo", 1) == 15_000);
        check("scan-round-grows",
                AetherEngine.ScanSession.roundTimeoutMs("ironclad", 99)
                        == 70_000);
        check("scan-probe-timeouts",
                AetherEngine.ScanSession.probeTimeoutMs(false) == 1_200
                && AetherEngine.ScanSession.probeTimeoutMs(true) == 2_500);
        check("scan-cadence",
                AetherEngine.ScanSession.PROBE_INTERVAL_MS == 50
                && AetherEngine.ScanSession.SETTLE_MS == 1_000);
        check("scan-backoff",
                AetherEngine.ScanSession.backoffMs(1) == 100
                && AetherEngine.ScanSession.backoffMs(99) == 500);
        AetherEngine.ScanSession ss = new AetherEngine.ScanSession(300);
        ss.record("1.1.1.1:443", 200);
        check("scan-first-healthy-enough", ss.enoughCandidates(1));
        Thread.sleep(350);
        check("scan-first-kept-after-deadline", ss.enoughCandidates(1));
        check("scan-best-kept-at-deadline",
                "1.1.1.1:443".equals(ss.bestEndpoint()));
        // Watchdog: registered scan engine is stopped at deadline.
        if (new File("/bin/sh").exists()) {
            AetherEngine eng = new AetherEngine();
            Process sleep = new ProcessBuilder("/bin/sh", "-c",
                    "sleep 30").start();
            setField(eng, "process", sleep);
            setField(eng, "running", true);
            AetherEngine.ScanSession timed =
                    new AetherEngine.ScanSession(500);
            long t0 = System.currentTimeMillis();
            AetherEngine.registerScan(timed, eng);
            boolean stopped = false;
            for (int i = 0; i < 12; i++) {
                if (!sleep.isAlive()) { stopped = true; break; }
                Thread.sleep(100);
            }
            long ms = System.currentTimeMillis() - t0;
            System.out.println("scan watchdog stopped engine in "
                    + ms + "ms (budget 500ms)");
            // No timer: engine keeps running past any old budget
            // until found/cancel; cancel stops it instantly.
            check("scan-no-watchdog-stop", !stopped);
            AetherEngine.cancelActiveScan();
            boolean cstopped = false;
            for (int i = 0; i < 100; i++) {
                if (!sleep.isAlive()) { cstopped = true; break; }
                Thread.sleep(50);
            }
            check("scan-cancel-stops-engine", cstopped);
            AetherEngine.unregisterScan(timed);
        }
    }

    static void readFully(InputStream in, byte[] buf) throws Exception {
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n < 0) throw new EOFException();
            off += n;
        }
    }

    static void pump(InputStream in, OutputStream out) {
        try {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
                out.flush();
            }
        } catch (Exception ignored) {}
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }
}
