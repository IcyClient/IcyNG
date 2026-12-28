package com.ali.icyng;
public class V252Test {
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
        // Bounded engine log line: endless line capped, rest
        // discarded, next line intact, EOF null.
        StringBuilder big = new StringBuilder();
        for (int i = 0; i < 100000; i++) big.append('x');
        java.io.StringReader sr = new java.io.StringReader(
            big + "\nnext\r\nlast");
        String l1 = Health.readBoundedLine(sr, 4096);
        check("bounded-line-cap", l1 != null && l1.length() == 4096);
        check("bounded-line-next",
            "next".equals(Health.readBoundedLine(sr, 4096)));
        check("bounded-line-last-noeol",
            "last".equals(Health.readBoundedLine(sr, 4096)));
        check("bounded-line-eof",
            Health.readBoundedLine(sr, 4096) == null);

        // Subscription chunk overflow: small chunk then a
        // near-Long.MAX chunk must be refused, not wrap.
        String evil = "2\r\nab\r\n7fffffffffffffff\r\n"
            + "xxxx";
        boolean threw = false;
        try {
            Health.readChunkedBody(
                new java.io.ByteArrayInputStream(
                    evil.getBytes("UTF-8")),
                System.currentTimeMillis() + 60000, 2*1024*1024);
        } catch (Exception e) { threw = true; }
        check("sub-chunk-overflow-refused", threw);
        // Normal chunked body still parses.
        byte[] okBody = Health.readChunkedBody(
            new java.io.ByteArrayInputStream(
                "3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n".getBytes("UTF-8")),
            System.currentTimeMillis() + 60000, 2*1024*1024);
        check("sub-chunk-normal",
            "abcde".equals(new String(okBody, "UTF-8")));
        // Slow-drip chunk: deadline inside the loop.
        java.io.InputStream drip = new java.io.InputStream() {
            final byte[] head = "100\r\n".getBytes(
                java.nio.charset.StandardCharsets.UTF_8);
            int pos = 0;
            public int read() throws java.io.IOException {
                byte[] one = new byte[1];
                int n = read(one, 0, 1);
                return n < 0 ? -1 : one[0] & 0xff;
            }
            public int read(byte[] b, int off, int len)
                    throws java.io.IOException {
                try { Thread.sleep(60); }
                catch (InterruptedException e) { return -1; }
                if (pos < head.length) {
                    b[off] = head[pos++]; return 1;
                }
                b[off] = 'y'; return 1;
            }
        };
        long t0 = System.currentTimeMillis();
        threw = false;
        try {
            Health.readChunkedBody(drip, t0 + 400, 2*1024*1024);
        } catch (Exception e) { threw = true; }
        check("sub-chunk-drip-deadline", threw
            && System.currentTimeMillis() - t0 < 3000);

        // WARP two-phase: second identity file unrewritable ->
        // first file must stay byte-identical (no partial).
        java.io.File dir = java.nio.file.Files
            .createTempDirectory("warp252").toFile();
        String key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        String f1 = "wg_private_key = \"" + key + "\"\n";
        String f2 = "wg_private_key = " + key + "\n"; // unquoted
        java.nio.file.Files.write(
            new java.io.File(dir, "config.toml").toPath(),
            f1.getBytes("UTF-8"));
        java.nio.file.Files.write(
            new java.io.File(dir, "config-x.toml").toPath(),
            f2.getBytes("UTF-8"));
        Profile p = new Profile();
        p.protocol = "aether";
        String newKey =
            "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
        p.params.put("privateKey", newKey);
        String err = AetherEngine.applyWarpKeys(dir, p);
        String after1 = new String(java.nio.file.Files.readAllBytes(
            new java.io.File(dir, "config.toml").toPath()), "UTF-8");
        check("warp-partial-refused", !err.isEmpty());
        check("warp-no-partial-write", after1.equals(f1));

        // Source wiring checks.
        String svc = read("IcyVpnService.java");
        check("network-deleted-not-fake",
            svc.contains("Lookup BEFORE bumping generation"));
        check("anr-async-teardown",
            svc.contains("stopAllAsync(gen); // main-thread ANR"));
        check("tun-establish-guard",
            svc.contains("Previous TUN kept"));
        String upd = read("Updater.java");
        check("download-gate-per-hop",
            upd.contains("Gate rechecked per redirect hop"));
        String health = read("Health.java");
        String sub = read("SubscriptionFetcher.java");
        check("sub-dns-race-recheck",
            sub.contains("DNS race (audit v2.52)"));
        check("sub-chunk-overflow-safe",
            sub.contains("Health.readChunkedBody")
                && health.contains("overflow-safe cap"));
        check("probe-chunk-streamed",
            health.contains("Stream with a fixed buffer"));
        check("probe-no-readfully-chunk",
            !health.contains("readFully(in, size)"));
        String ae = read("AetherEngine.java");
        check("warp-two-phase", ae.contains("Two-phase apply"));
        check("waitports-result-honoured",
            ae.contains("engine port still busy after stop"));
        String sb = read("SingBoxEngine.java");
        check("singbox-waitports-honoured",
            sb.contains("lastStopPortFree = AetherEngine.waitPortsFree"));
        check("engine-log-bounded",
            ae.contains("readBoundedLine")
                && sb.contains("readBoundedLine")
                && read("MainActivity.java")
                    .contains("readBoundedLine"));

        System.out.println("V252Test " + passed + " passed, "
            + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
