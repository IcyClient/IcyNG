package com.ali.icyng;
public class V249Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    static String read(String name) throws Exception {
        for (String base : new String[]{".", "source",
                System.getProperty("user.home")
                    + "/workspace/projects/icyng/source"}) {
            java.io.File f = new java.io.File(base
                + "/app/src/main/java/com/ali/icyng/" + name);
            if (f.exists()) return new String(
                java.nio.file.Files.readAllBytes(f.toPath()), "UTF-8");
        }
        return "";
    }
    public static void main(String[] a) throws Exception {
        // Random session ports: high, free, distinct, avoid-listed.
        java.util.Set<Integer> avoid = new java.util.HashSet<>();
        int p1 = AetherEngine.allocateSessionPort(avoid);
        avoid.add(p1);
        int p2 = AetherEngine.allocateSessionPort(avoid);
        check("session-port-high", p1 >= 40000 && p1 < 60000);
        check("session-port-distinct", p2 >= 40000 && p2 != p1);
        check("session-port-not-fixed", p1 != 1819 && p1 != 1821
            && p1 != 1820 && p1 != 10808);
        check("session-port-free", AetherEngine.portFree(p1));

        // buildArgs carries the session binds.
        Profile ae = Profile.parse("aether://x#t");
        String args = String.join(" ", AetherEngine.buildArgs(
            ae, "/n", "/s", 45678, 45679));
        check("args-bind-session",
            args.contains("--bind 127.0.0.1:45678"));
        check("args-psiphon-bind-session",
            args.contains("--psiphon-bind 127.0.0.1:45679"));
        String defArgs = String.join(" ", AetherEngine.buildArgs(
            ae, "/n", "/s"));
        check("args-bind-default",
            defArgs.contains("--bind 127.0.0.1:1819")
            && defArgs.contains("--psiphon-bind 127.0.0.1:1821"));

        // No java.net.Proxy SOCKS anywhere (local DNS leak).
        for (String f : new String[]{"Health.java",
                "AetherEngine.java", "Updater.java",
                "GeoUpdate.java", "SubscriptionFetcher.java",
                "MainActivity.java"}) {
            check("no-proxy-socks-" + f,
                !read(f).contains("Proxy.Type.SOCKS"));
        }

        // SOCKS handshake is domain-form with auth (in-memory;
        // this VM blocks direct TCP for the JVM, so no listener).
        {
            java.io.PipedOutputStream clientOut =
                new java.io.PipedOutputStream();
            java.io.PipedInputStream serverIn =
                new java.io.PipedInputStream(clientOut);
            java.io.PipedOutputStream serverOut =
                new java.io.PipedOutputStream();
            java.io.PipedInputStream clientIn =
                new java.io.PipedInputStream(serverOut);
            final String[] seen = {"", "", ""};
            Thread server = new Thread(() -> {
                try {
                    int ver = serverIn.read();
                    int n = serverIn.read();
                    int method = -1;
                    for (int i = 0; i < n; i++) method = serverIn.read();
                    seen[0] = ver + "/" + method;
                    serverOut.write(new byte[]{5, 2});
                    serverOut.flush();
                    serverIn.read();
                    int ul = serverIn.read();
                    byte[] ub = new byte[ul];
                    int off = 0;
                    while (off < ul) off += serverIn.read(ub, off, ul - off);
                    seen[1] = new String(ub, "UTF-8");
                    int pl = serverIn.read();
                    for (int i = 0; i < pl; i++) serverIn.read();
                    serverOut.write(new byte[]{1, 0});
                    serverOut.flush();
                    serverIn.read(); serverIn.read(); serverIn.read();
                    int atyp = serverIn.read();
                    int hl = serverIn.read();
                    byte[] hb = new byte[hl];
                    off = 0;
                    while (off < hl) off += serverIn.read(hb, off, hl - off);
                    seen[2] = atyp + ":" + new String(hb, "UTF-8");
                    serverIn.read(); serverIn.read();
                    serverOut.write(new byte[]{5,0,0,1,127,0,0,1,0,0});
                    serverOut.flush();
                } catch (Exception ignored) {}
            });
            server.setDaemon(true); server.start();
            Health.socksHandshake(clientIn, clientOut,
                "icyng", "secretpair", "example.invalid", 8080);
            server.join(5000);
            check("socks-greeting-auth", "5/2".equals(seen[0]));
            check("socks-auth-user", "icyng".equals(seen[1]));
            check("socks-domain-atyp",
                "3:example.invalid".equals(seen[2]));
        }

        // HTTP exchange: chunked body, header injection blocked.
        {
            String response = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: text/plain\r\n"
                + "Transfer-Encoding: chunked\r\n\r\n"
                + "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
            java.io.ByteArrayOutputStream reqOut =
                new java.io.ByteArrayOutputStream();
            java.util.Map<String,String> headers =
                new java.util.LinkedHashMap<>();
            headers.put("User-Agent", "IcyNG-Test");
            headers.put("X-Bad", "a\r\nInjected: 1");
            final java.io.ByteArrayOutputStream body =
                new java.io.ByteArrayOutputStream();
            Health.SocksHttpResponse r = Health.exchangeHttp(
                new java.io.ByteArrayInputStream(
                    response.getBytes("UTF-8")),
                reqOut, "example.invalid", 8080, "/path?q=1",
                headers, (buf, off, len) -> {
                    body.write(buf, off, len); return true;
                });
            check("fetch-status", r.status == 200);
            check("fetch-chunked-body",
                "hello world".equals(body.toString("UTF-8")));
            String req = reqOut.toString("UTF-8");
            check("fetch-header-injection-blocked",
                !req.contains("Injected"));
            check("fetch-host-header",
                req.contains("Host: example.invalid:8080"));
            check("fetch-identity-encoding",
                req.contains("Accept-Encoding: identity"));
        }

        // Streaming content-length body (download path).
        {
            byte[] payload = new byte[100000];
            java.util.Arrays.fill(payload, (byte) 'x');
            java.io.ByteArrayOutputStream resp =
                new java.io.ByteArrayOutputStream();
            resp.write(("HTTP/1.1 200 OK\r\n"
                + "Content-Length: 100000\r\n\r\n")
                .getBytes("UTF-8"));
            resp.write(payload);
            final long[] streamed = {0};
            Health.SocksHttpResponse r2 = Health.exchangeHttp(
                new java.io.ByteArrayInputStream(resp.toByteArray()),
                new java.io.ByteArrayOutputStream(),
                "example.invalid", 0, "/big", null,
                (buf, off, len) -> {
                    streamed[0] += len; return true;
                });
            check("stream-status", r2.status == 200);
            check("stream-bytes", streamed[0] == 100000);
        }

        // Updater redirect allowlist still enforced.
        boolean rejected = false;
        try {
            Updater.githubRedirect(
                "https://evil.example.com/x", 200, null);
        } catch (Exception e) { rejected = true; }
        check("updater-allowlist", rejected);
        check("updater-redirect-ok",
            "https://objects.githubusercontent.com/a".equals(
                Updater.githubRedirect(
                    "https://github.com/a", 302,
                    "https://objects.githubusercontent.com/a")));

        System.out.println("V249: " + passed + " passed, "
            + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
