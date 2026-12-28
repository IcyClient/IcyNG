package com.ali.icyng;
public class V256Test {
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
    static String readRoot(String rel) throws Exception {
        for (String base : new String[]{".", "source",
                System.getProperty("user.home")
                    + "/workspace/projects/icyng/source"}) {
            java.io.File f = new java.io.File(base + "/" + rel);
            if (f.exists()) return new String(
                java.nio.file.Files.readAllBytes(f.toPath()), "UTF-8");
        }
        return "";
    }
    public static void main(String[] a) throws Exception {
        // sing-box random session port (v2.56): config binds the
        // given port, bad port is explicit, legacy default only
        // for the no-port overload.
        Profile tuic = new Profile();
        tuic.protocol = "tuic"; tuic.address = "example.com";
        tuic.port = 443; tuic.credential = "uuid";
        tuic.params.put("password", "pw");
        String cfg = SingBoxEngine.buildConfig(
                tuic, "icyng", "synthetic-pass", 45678);
        check("singbox-session-port",
            cfg.contains("\"listen_port\":45678")
            && !cfg.contains("\"listen_port\":1820"));
        check("singbox-session-auth",
            cfg.contains("\"username\":\"icyng\""));
        boolean badPort = false;
        try {
            SingBoxEngine.buildConfig(tuic, "u", "p", 0);
        } catch (IllegalArgumentException e) { badPort = true; }
        check("singbox-bad-port-explicit", badPort);
        check("singbox-legacy-default",
            SingBoxEngine.buildConfig(tuic, "u", "p")
                .contains("\"listen_port\":1820"));
        String sb = read("SingBoxEngine.java");
        check("singbox-allocates-random",
            sb.contains("AetherEngine.allocateSessionPort")
            && sb.contains("sessionOwner == this"));
        String svc = read("IcyVpnService.java");
        check("singbox-hop-live-port",
            svc.contains("singBoxEngine.socksPort()")
            && !svc.contains(
                "buildSocksHop(SingBoxEngine.SOCKS_PORT"));

        // Interim 1xx skipped (v2.56): 103 + 100 then final 200.
        check("interim-classify",
            Health.isInterimStatus(100)
            && Health.isInterimStatus(103)
            && !Health.isInterimStatus(101)
            && !Health.isInterimStatus(200));
        {
            String response = "HTTP/1.1 103 Early Hints\r\n"
                + "Link: </x>; rel=preload\r\n\r\n"
                + "HTTP/1.1 100 Continue\r\n\r\n"
                + "HTTP/1.1 200 OK\r\n"
                + "Content-Length: 5\r\n\r\nhello";
            final java.io.ByteArrayOutputStream body =
                new java.io.ByteArrayOutputStream();
            Health.SocksHttpResponse r = Health.exchangeHttp(
                new java.io.ByteArrayInputStream(
                    response.getBytes("UTF-8")),
                new java.io.ByteArrayOutputStream(),
                "example.invalid", 0, "/", null,
                (buf, off, len) -> {
                    body.write(buf, off, len); return true;
                });
            check("interim-final-status", r.status == 200);
            check("interim-body", "hello".equals(
                body.toString("UTF-8")));
            check("interim-headers-not-polluted",
                r.header("link").isEmpty());
        }
        {
            // Endless interim responses are capped, not a hang.
            StringBuilder sb2 = new StringBuilder();
            for (int i = 0; i < 10; i++) {
                sb2.append("HTTP/1.1 103 Early Hints\r\n\r\n");
            }
            boolean capped = false;
            try {
                Health.exchangeHttp(
                    new java.io.ByteArrayInputStream(
                        sb2.toString().getBytes("UTF-8")),
                    new java.io.ByteArrayOutputStream(),
                    "example.invalid", 0, "/", null,
                    (buf, off, len) -> true);
            } catch (Exception e) { capped = true; }
            check("interim-capped", capped);
        }

        // Geo set transactional (v2.56): second install fails
        // (target is a directory) -> first file restored.
        {
            java.io.File dir = java.nio.file.Files
                .createTempDirectory("geo256").toFile();
            java.io.File ip = new java.io.File(dir, "geoip.dat");
            java.io.File site = new java.io.File(dir, "geosite.dat");
            java.nio.file.Files.write(ip.toPath(),
                "old-ip".getBytes("UTF-8"));
            site.mkdirs(); // install of geosite must fail
            java.io.File dl1 = new java.io.File(dir, "dl1");
            java.io.File dl2 = new java.io.File(dir, "dl2");
            java.nio.file.Files.write(dl1.toPath(),
                "new-ip".getBytes("UTF-8"));
            java.nio.file.Files.write(dl2.toPath(),
                "new-site".getBytes("UTF-8"));
            boolean threw = false;
            try {
                GeoUpdate.installGeoSet(dir,
                    java.util.Arrays.asList(
                        "geoip.dat", "geosite.dat"),
                    java.util.Arrays.asList(dl1, dl2),
                    java.util.Arrays.asList(
                        Updater.sha256Hex(dl1),
                        Updater.sha256Hex(dl2)));
            } catch (Exception e) { threw = true; }
            check("geo-set-failure-throws", threw);
            check("geo-set-restored",
                "old-ip".equals(new String(
                    java.nio.file.Files.readAllBytes(
                        ip.toPath()), "UTF-8")));
            // Hash mismatch: nothing changes, false.
            site.delete();
            java.nio.file.Files.write(site.toPath(),
                "old-site".getBytes("UTF-8"));
            boolean ok = GeoUpdate.installGeoSet(dir,
                java.util.Arrays.asList("geoip.dat", "geosite.dat"),
                java.util.Arrays.asList(dl1, dl2),
                java.util.Arrays.asList(
                    Updater.sha256Hex(dl1), "00"));
            check("geo-set-hash-mismatch", !ok
                && "old-ip".equals(new String(
                    java.nio.file.Files.readAllBytes(
                        ip.toPath()), "UTF-8")));
            // Happy path installs both.
            ok = GeoUpdate.installGeoSet(dir,
                java.util.Arrays.asList("geoip.dat", "geosite.dat"),
                java.util.Arrays.asList(dl1, dl2),
                java.util.Arrays.asList(
                    Updater.sha256Hex(dl1),
                    Updater.sha256Hex(dl2)));
            check("geo-set-installs", ok
                && "new-ip".equals(new String(
                    java.nio.file.Files.readAllBytes(
                        ip.toPath()), "UTF-8"))
                && "new-site".equals(new String(
                    java.nio.file.Files.readAllBytes(
                        site.toPath()), "UTF-8")));
        }

        // goAsync replaced by JobService (v2.56).
        String job = read("FetchJobService.java");
        check("fetch-job-service",
            job.contains("extends JobService")
            && job.contains("setExpedited(true)")
            && job.contains("jobFinished(params, false)"));
        check("receivers-use-job",
            read("FreeConfigFetcher.java")
                .contains("FetchJobService.schedule")
            && read("SubscriptionFetcher.java")
                .contains("FetchJobService.schedule")
            && !read("FreeConfigFetcher.java")
                .contains("goAsync()")
            && !read("SubscriptionFetcher.java")
                .contains("goAsync()"));
        check("fetch-job-manifest",
            readRoot("app/src/main/AndroidManifest.xml")
                .contains("FetchJobService")
            && readRoot("app/src/main/AndroidManifest.xml")
                .contains("BIND_JOB_SERVICE"));

        // Was-connected after update (v2.56).
        check("was-connected-persist",
            svc.contains("persistWasConnected(true, activeId)")
            && svc.contains("persistWasConnected(false, \"\")")
            && svc.contains("setBoolCommit(\"wasConnected\""));
        String boot = read("BootReceiver.java");
        check("was-connected-reconnect",
            boot.contains("ACTION_MY_PACKAGE_REPLACED")
            && boot.contains("wasConnected")
            && boot.contains("wasConnectedProfileId"));
        check("was-connected-not-in-backup",
            !StoreData.backupSettingAllowed("wasConnected")
            && StoreData.backupSettingAllowed("exitIpAuto"));

        // Exit-IP auto toggle (v2.56).
        check("exit-ip-auto-gate",
            svc.contains("getBool(\"exitIpAuto\", true)"));
        check("exit-ip-auto-ui",
            read("MainActivity.java").contains("\"exitIpAuto\""));

        // setUnderlyingNetworks (v2.56).
        check("underlying-networks",
            svc.contains("setUnderlyingNetworks(")
            && svc.contains("NET_CAPABILITY_NOT_VPN")
            && svc.contains("applyUnderlyingNetworks(physical)"));

        // Minify (v2.56): R8 in manual build + keep rules.
        check("minify-r8",
            readRoot("build-manual.sh")
                .contains("com.android.tools.r8.R8")
            && readRoot("app/proguard-rules.pro")
                .contains("-keep class libv2ray.**")
            && readRoot("app/build.gradle")
                .contains("minifyEnabled true"));

        // Audit follow-ups (v2.56 second pass).
        check("sub-interim-1xx",
            read("SubscriptionFetcher.java")
                .contains("Health.isInterimStatus(resp.code)"));
        check("readline-overlong-throws",
            read("Health.java").contains("HTTP line too long"));
        check("singbox-wait-greeting",
            read("SingBoxEngine.java")
                .contains("not the sing-box socks inbound"));
        check("was-connected-revoke-error-clear",
            svc.contains("onRevoke()")
            && svc.contains(
                "if (statusCode == ST_ERROR) persistWasConnected"));
        check("geo-no-copy-over",
            !read("GeoUpdate.java").contains("copy(tmp, target)"));
        check("geo-recovery",
            read("GeoUpdate.java").contains("recoverGeoSet")
            && svc.contains("GeoUpdate.recoverGeoSet(dir)"));
        check("exit-ip-status-and-url",
            svc.contains("r.status == 200")
            && svc.contains("\"connInfoUrl\""));
        check("geo-card-guard",
            read("MainActivity.java")
                .contains("geo.setEnabled(false)"));
        check("exit-row-manual-check",
            read("MainActivity.java")
                .contains("exitRow.setOnClickListener"));

        AetherEngine.ScanSession scan =
                new AetherEngine.ScanSession();
        check("scan-none-not-enough", !scan.enoughCandidates(99));
        scan.nextRound();
        scan.record("9.9.9.9:443", 400);
        check("scan-first-healthy-stops",
                scan.enoughCandidates(1)
                && "9.9.9.9:443".equals(scan.bestEndpoint()));
        scan.record("1.1.1.1:443", 50);
        check("scan-no-lowest-ping-hunt",
                "9.9.9.9:443".equals(scan.bestEndpoint()));
        scan.cancel();
        check("scan-cancel-late-ignored",
                !scan.record("2.2.2.2:443", 10)
                && "9.9.9.9:443".equals(scan.bestEndpoint()));
        check("scan-caller-stops-first",
            read("MainActivity.java").contains(
                "First healthy endpoint wins"));

        Profile aeNo = new Profile();
        aeNo.protocol = "aether";
        check("endpoint-none-not-fixed",
                !AetherEngine.hasFixedEndpoint(aeNo));
        aeNo.address = "1.2.3.4"; aeNo.port = 443;
        check("endpoint-saved-fixed",
                AetherEngine.hasFixedEndpoint(aeNo));
        check("endpoint-no-auto-scan-args",
                AetherEngine.buildArgs(aeNo, "/x", "/y")
                        .contains("--no-quick-reconnect"));
        check("endpoint-manual-scan-suggest",
            read("IcyVpnService.java")
                .contains("ae_no_endpoint_manual")
            && read("AetherEngine.java")
                .contains("NO_ENDPOINT_SAVED"));
        check("exit-info-complete-variable",
            read("MainActivity.java").contains("exitView.setMaxLines(2)"));

        check("update-fixed-repo-web",
            "https://github.com/fittxni/IcyNG/releases/latest"
                    .equals(Updater.latestUrl())
            && !read("Updater.java").contains("api.github.com/repos"));
        check("update-tag-redirect",
            "v2.56".equals(Updater.tagFromLocation(
                "https://github.com/fittxni/IcyNG/releases/tag/v2.56"))
            && Updater.tagFromLocation(
                "https://github.com/fittxni/IcyNG/releases").isEmpty());
        check("update-tag-atom-prerelease",
            "2.57-beta1".equals(Updater.tagFromAtom(
                "<entry><link href=\"https://github.com/fittxni"
                + "/IcyNG/releases/tag/2.57-beta1\"/></entry>")));
        java.util.List<Updater.Asset> assets =
                Updater.parseExpandedAssets(
                "<a href=\"/fittxni/IcyNG/releases/download/v2.56"
                + "/IcyNG-v2.56-arm64-v8a.apk\">x</a>"
                + "<a href=\"/fittxni/IcyNG/releases/download/v2.56"
                + "/public-key.asc\">k</a>", "v2.56");
        check("update-assets-parse", assets.size() == 2
            && assets.get(0).name.endsWith("arm64-v8a.apk")
            && assets.get(0).url.startsWith("https://github.com/"));
        check("update-no-repo-field",
            !read("MainActivity.java").contains("updateRepo")
            && read("MainActivity.java")
                    .contains("update_prerelease"));

        System.out.println("V256: " + passed + " passed, "
            + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
