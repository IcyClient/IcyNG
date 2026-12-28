package com.ali.icyng;
public class V251Test {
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
        // Direct-fetch registry: cancel runs every action once.
        boolean[] hit = {false, false};
        Runnable r1 = Health.registerDirectFetch(() -> hit[0] = true);
        Runnable r2 = Health.registerDirectFetch(() -> hit[1] = true);
        check("direct-registered", Health.directFetchCountForTest() >= 2);
        Health.unregisterDirectFetch(r2);
        int n = Health.cancelDirectFetches();
        check("direct-cancel-ran", hit[0] && !hit[1] && n >= 1);
        check("direct-registry-empty",
            Health.directFetchCountForTest() == 0);
        check("direct-cancel-empty", Health.cancelDirectFetches() == 0);

        // Trial order: cached first, all candidates kept, dedup.
        String[] order = Health.trialOrderWithCachedFirst("DE",
            new String[]{"US", "DE", "NL"});
        check("trial-cached-first", order.length == 3
            && order[0].equals("DE") && order[1].equals("US")
            && order[2].equals("NL"));
        String[] order2 = Health.trialOrderWithCachedFirst("",
            new String[]{"US", "NL"});
        check("trial-no-cache", order2.length == 2
            && order2[0].equals("US"));
        String[] order3 = Health.trialOrderWithCachedFirst("XX", null);
        check("trial-null-candidates", order3.length == 1
            && order3[0].equals("XX"));

        // Slow-drip SOCKS handshake: server drips one greeting
        // byte every 400ms; per-read SoTimeout (700ms) alone
        // would let the handshake run for many seconds. The
        // wall-clock deadline must cut it near 700ms.
        java.net.ServerSocket server = new java.net.ServerSocket(
            0, 1, java.net.InetAddress.getByName("127.0.0.1"));
        Thread drip = new Thread(() -> {
            try (java.net.Socket c = server.accept()) {
                java.io.InputStream in = c.getInputStream();
                in.read(new byte[64]);
                java.io.OutputStream out = c.getOutputStream();
                for (int i = 0; i < 20; i++) {
                    out.write(5); out.flush();
                    Thread.sleep(400);
                }
            } catch (Exception ignored) {}
        });
        drip.setDaemon(true); drip.start();
        long t0 = System.currentTimeMillis();
        boolean threw = false;
        try {
            Health.socksConnect(server.getLocalPort(), "", "",
                "example.com", 443, 700).close();
        } catch (Exception e) { threw = true; }
        long elapsed = System.currentTimeMillis() - t0;
        server.close();
        check("slowdrip-handshake-throws", threw);
        check("slowdrip-handshake-deadline", elapsed < 2500);

        // Source wiring checks.
        String svc = read("IcyVpnService.java");
        check("gate-cancels-direct",
            svc.contains("Health.cancelDirectFetches()"));
        check("country-cache-keyed",
            svc.contains("bestCountryKey")
                && svc.contains("trialOrderWithCachedFirst"));
        check("country-no-blind-cache",
            !svc.contains("pings.put(cachedCc, 1L)"));
        String upd = read("Updater.java");
        check("updater-registers-direct",
            upd.contains("registerDirectFetch"));
        String sub = read("SubscriptionFetcher.java");
        check("subfetch-registers-direct",
            sub.contains("registerDirectFetch"));
        String main = read("MainActivity.java");
        check("warp-cancel-wired",
            main.contains("cancelWarpRegistration()")
                && main.contains("warpRegCancelled"));
        check("warp-no-retry-after-cancel",
            main.contains("&& !warpRegCancelled; attempt++)"));
        String health = read("Health.java");
        check("handshake-deadline-thread",
            health.contains("socks-handshake-deadline"));

        // '@' in URI path parses (audit v2.51).
        Profile atPath = Profile.parse(
            "vless://11111111-2222-3333-4444-555555555555"
            + "@example.com:443?type=ws&path=/ws@x#n");
        check("at-in-path", atPath != null
            && "example.com".equals(atPath.address)
            && atPath.port == 443);
        Profile atPath2 = Profile.parse(
            "vless://11111111-2222-3333-4444-555555555555"
            + "@example.com:443/ws@path?type=ws#n");
        check("at-in-raw-path", atPath2 != null
            && "example.com".equals(atPath2.address));
        // Mixed WG conf + share link: both imported.
        String wg = "[Interface]\nPrivateKey = "
            + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
            + "Address = 10.0.0.2/32\n[Peer]\nPublicKey = "
            + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
            + "Endpoint = example.com:51820\n"
            + "AllowedIPs = 0.0.0.0/0\n"
            + "vless://11111111-2222-3333-4444-555555555555"
            + "@example.org:443?security=tls#mixed";
        Profile.ImportResult mixed = Profile.parseImportResult(wg);
        check("mixed-wg-plus-link", mixed.profiles.size() >= 2);
        // validateEdit catches bad port/interval.
        Subscription bad = new Subscription();
        bad.url = "https://example.com/sub";
        bad.overridePort = 99999;
        check("validate-bad-port",
            !bad.validateEdit().isEmpty());
        Subscription bad2 = new Subscription();
        bad2.url = "https://example.com/sub";
        bad2.userIntervalHours = 0;
        check("validate-bad-interval",
            !bad2.validateEdit().isEmpty());
        String main2 = read("MainActivity.java");
        check("tab-clamp-6", main2.contains("Math.min(5,"));
        check("dead-entry-proxy-removed",
            !main2.contains("Entry proxy config id"));
        check("collapsed-not-counted",
            main2.contains("if (!isCollapsed) shown++"));
        check("validate-edit-called",
            main2.contains("probe.validateEdit()"));

        System.out.println("V251Test " + passed + " passed, "
            + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
