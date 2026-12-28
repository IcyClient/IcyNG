package com.ali.icyng;
public class V248Test {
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
        // Direct-only stats read is real traffic, not empty.
        String directOnly = "direct,uplink,100;direct,downlink,250";
        check("stats-direct-tag", Health.statsHasDirectTag(directOnly)
            && !Health.statsHasProxyTag(directOnly));
        check("stats-no-direct", !Health.statsHasDirectTag(
            "proxy,uplink,5") && !Health.statsHasDirectTag(null)
            && !Health.statsHasDirectTag(""));
        long[] d = XrayConfig.statsDeltaForTag(directOnly, "direct");
        check("stats-direct-delta", d[0] == 100 && d[1] == 250);

        // Slow-drip probe must hit the wall-clock deadline:
        // local HTTP server drips the status line 1 byte/250ms;
        // read-timeout alone (per-read) would take >4s.
        java.net.ServerSocket http = new java.net.ServerSocket(0);
        int httpPort = http.getLocalPort();
        Thread drip = new Thread(() -> {
            try (java.net.Socket s = http.accept()) {
                byte[] buf = new byte[4096];
                s.getInputStream().read(buf);
                java.io.OutputStream out = s.getOutputStream();
                for (byte b : "HTTP/1.1 204 No Content\r\n\r\n"
                        .getBytes("UTF-8")) {
                    out.write(b); out.flush();
                    Thread.sleep(250);
                }
            } catch (Exception ignored) {}
        });
        drip.setDaemon(true); drip.start();
        // Minimal SOCKS5 no-auth relay to the drip server.
        java.net.ServerSocket socks = new java.net.ServerSocket(0);
        int socksPort = socks.getLocalPort();
        Thread relay = new Thread(() -> {
            try (java.net.Socket c = socks.accept()) {
                java.io.InputStream in = c.getInputStream();
                java.io.OutputStream out = c.getOutputStream();
                int ver = in.read(), n = in.read();
                for (int i = 0; i < n; i++) in.read();
                out.write(new byte[]{5, 0}); out.flush();
                in.read(); in.read(); in.read();
                int atyp = in.read();
                if (atyp == 3) { int l = in.read();
                    for (int i = 0; i < l; i++) in.read(); }
                else if (atyp == 1) { for (int i = 0; i < 4; i++) in.read(); }
                in.read(); in.read();
                java.net.Socket t = new java.net.Socket(
                    "127.0.0.1", httpPort);
                out.write(new byte[]{5,0,0,1,127,0,0,1,0,0});
                out.flush();
                Thread up = new Thread(() -> {
                    try { in.transferTo(t.getOutputStream()); }
                    catch (Exception ignored) {}
                });
                up.setDaemon(true); up.start();
                t.getInputStream().transferTo(out);
            } catch (Exception ignored) {}
        });
        relay.setDaemon(true); relay.start();
        long t0 = System.currentTimeMillis();
        long ms = AetherEngine.probeUrlOnce(socksPort, 1000,
            "http://127.0.0.1:" + httpPort + "/");
        long elapsed = System.currentTimeMillis() - t0;
        check("probe-slow-drip-deadline", ms == Health.PING_FAILED
            && elapsed < 3000);
        http.close(); socks.close();

        String svc = read("IcyVpnService.java");
        String main = read("MainActivity.java");
        String widget = read("IcyWidgetProvider.java");
        String aether = read("AetherEngine.java");
        String health = read("Health.java");
        check("fetch-gate-scan-resync",
            svc.split("syncFetchGate\\(\\);").length >= 5);
        check("onlost-not-onavailable",
            !svc.contains("onAvailable(network);\n                }")
            && svc.contains("lastNetworkEventMs = 0;"));
        check("probe-host-memory",
            svc.contains("lastProbeUrlIndex = i;"));
        check("stats-direct-only-counted",
            svc.contains("!Health.statsHasDirectTag(raw)"));
        check("stop-clears-stale-exit",
            svc.contains("No stale session data on Home"));
        check("notification-status-title",
            svc.contains("notif_connected_title)\n                        + (name.isEmpty()")
            || svc.contains("+ (name.isEmpty() ? \"\" : \" — \" + name)"));
        check("notification-gen-guard",
            svc.contains("genAtBuild != generation.get()"));
        check("session-duration-preserved",
            svc.contains("if (startedAt == 0) startedAt"));
        check("update-pending-validated",
            main.contains("validPendingUpdateTag()")
            && main.contains("compareVersions(tag, currentVersion()) <= 0"));
        check("update-quiet-no-toast",
            main.contains("if (!updateCheckQuiet) runOnUiThread"));
        check("update-inflight-guard",
            main.contains("updateCheckInFlight.compareAndSet"));
        check("widget-dynamic-light-accent",
            widget.contains("system_accent1_200")
            && !widget.contains("system_accent1_600"));
        check("widget-total-includes-direct",
            widget.contains("directDownBytes")
            && widget.contains("directUpBytes"));
        check("aether-stop-port-verify",
            aether.contains("Orphan child may still hold a port"));
        check("aether-scan-remember-tree",
            aether.contains("rememberTree(process);"));
        check("health-probe-deadline",
            health.contains("probe-deadline"));
        // Owner constraints stay.
        check("home-scrollable-kept",
            main.contains("scroll.setFillViewport(true);"));
        check("update-default-repo-kept",
            "fittxni/IcyNG".equals(Updater.DEFAULT_REPO));

        // Security batch (audit v2.48).
        check("redact-new-schemes",
            !Health.redact("trojan-go://u:p@h:443").contains("u:p")
            && !Health.redact("socks5h://u:p@h:1080").contains("u:p")
            && !Health.redact("naive+https://u:p@h").contains("u:p"));
        check("redact-json-secretkey",
            !Health.redact("{\"secretKey\":\"abc123\"}")
                .contains("abc123")
            && !Health.redact("{\"wg_private_key\":\"xyz789\"}")
                .contains("xyz789"));
        String xray = read("XrayConfig.java");
        String profile = read("Profile.java");
        check("freedom-redirect-rejected",
            xray.contains("custom config freedom redirect"));
        check("iran-direct-tun-scoped",
            xray.split("tun-in").length >= 3);
        check("tunnel-target-validated",
            xray.contains("custom config tunnel target private"));
        check("dns-list-guard",
            profile.contains("privateEndpointList(param(\"dns\"))"));

        check("trial-internal-cache-early-accept",
            svc.contains("bestCountryCc")
            && svc.contains("ms <= 300")
            && svc.contains("waitSocks(enginePort, 0)"));
        check("scan-round-no-overall-cap-doc",
            aether.contains("no\n            // overall scan cap")
            || aether.contains("overall scan cap"));
        System.out.println("V248: "+passed+" passed, "+failed+" failed");
        if(failed>0) System.exit(1);
    }
}
