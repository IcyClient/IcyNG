package com.ali.icyng;
public class V247Test {
    static int passed=0, failed=0;
    static void check(String n, boolean c){
        if(c){passed++;System.out.println("PASS "+n);}
        else{failed++;System.out.println("FAIL "+n);}
    }
    public static void main(String[] a) throws Exception {
        // 1. Editor WARP keys wired to the engine identity.
        X25519.KeyPair kp = X25519.generate();
        String priv = kp.privateKeyB64(), pub = kp.publicKeyB64();
        check("warpkey-valid-pair",
            AetherEngine.warpKeyError(priv, pub).isEmpty()
            && AetherEngine.warpKeyError("", "").isEmpty());
        check("warpkey-invalid-private",
            "warp-private-key".equals(
                AetherEngine.warpKeyError("not-a-key!!", "")));
        check("warpkey-invalid-public",
            "warp-public-key".equals(
                AetherEngine.warpKeyError("", "nope")));
        X25519.KeyPair other = X25519.generate();
        check("warpkey-pair-mismatch",
            "warp-key-pair".equals(AetherEngine.warpKeyError(
                priv, other.publicKeyB64())));
        WarpKeys.MasqueKeyPair mk = WarpKeys.generateMasque();
        check("warpkey-masque-valid",
            AetherEngine.warpKeyError(mk.privateKeyB64,
                mk.publicKeyB64).isEmpty());
        String identity = "device_id = \"synthetic\"\n"
            + "wg_private_key = \""
            + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n"
            + "wg_peer_public_key = \""
            + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n"
            + "key_pem = \"-----BEGIN PRIVATE KEY-----\\nold\\n"
            + "-----END PRIVATE KEY-----\"\n";
        String applied = AetherEngine.applyWarpKeysToIdentity(
            identity, priv, pub);
        check("warpkey-identity-wg-applied", applied != null
            && applied.contains("wg_private_key = \"" + priv + "\"")
            && applied.contains("wg_peer_public_key = \"" + pub + "\"")
            && applied.contains("device_id = \"synthetic\""));
        String appliedM = AetherEngine.applyWarpKeysToIdentity(
            identity, mk.privateKeyB64, mk.publicKeyB64);
        check("warpkey-identity-masque-applied", appliedM != null
            && appliedM.contains("key_pem = \"-----BEGIN PRIVATE KEY-----")
            && !appliedM.contains("old"));
        check("warpkey-identity-no-field-unchanged",
            "device_id = \"x\"\n".equals(
                AetherEngine.applyWarpKeysToIdentity(
                    "device_id = \"x\"\n", priv, pub)));
        check("warpkey-identity-unwritable-null",
            AetherEngine.applyWarpKeysToIdentity(
                "wg_private_key = '''multi\nline'''\n", priv, "") == null);
        // applyWarpKeys on a real temp state dir (synthetic keys).
        java.io.File dir = java.nio.file.Files.createTempDirectory(
            "icyng-v247").toFile();
        try {
            Profile p = new Profile();
            p.protocol = "aether";
            p.params.put("privateKey", priv);
            p.params.put("publicKey", pub);
            check("warpkey-apply-missing-identity",
                "warp-identity-missing".equals(
                    AetherEngine.applyWarpKeys(dir, p)));
            java.io.File idf = new java.io.File(dir, "config");
            java.nio.file.Files.write(idf.toPath(),
                identity.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            check("warpkey-apply-ok",
                AetherEngine.applyWarpKeys(dir, p).isEmpty());
            String onDisk = new String(java.nio.file.Files.readAllBytes(
                idf.toPath()), java.nio.charset.StandardCharsets.UTF_8);
            check("warpkey-apply-on-disk",
                onDisk.contains("wg_private_key = \"" + priv + "\""));
            Profile bad = new Profile();
            bad.params.put("privateKey", "garbage!!");
            String badErr = AetherEngine.applyWarpKeys(dir, bad);
            check("warpkey-apply-invalid-clear-error",
                "warp-private-key".equals(badErr)
                && !badErr.contains("garbage"));
            Profile none = new Profile();
            check("warpkey-apply-none-ok",
                AetherEngine.applyWarpKeys(dir, none).isEmpty());
        } finally {
            for (java.io.File f : dir.listFiles()) f.delete();
            dir.delete();
        }
        // Editor validation + preview/log never carry the private key.
        AetherEditor.Fields f = new AetherEditor.Fields();
        f.privateKey = "garbage!!";
        check("warpkey-editor-validate",
            AetherEditor.validate(f).contains("warp-private-key"));
        f.privateKey = priv; f.publicKey = pub;
        check("warpkey-editor-validate-ok",
            AetherEditor.validate(f).stream()
                .noneMatch(e -> e.startsWith("warp-")));
        check("warpkey-preview-redacted",
            !AetherEditor.previewCommand(f).contains(priv));
        check("warpkey-log-redacted",
            !Health.redact("wg_private_key = \"" + priv + "\"")
                .contains(priv)
            && !Health.redact("key_pem=" + priv).contains(priv));

        // 2. Scan-cancel claim release (owner-only).
        AetherEngine.ScanSession s1 = new AetherEngine.ScanSession();
        AetherEngine.ScanSession s2 = new AetherEngine.ScanSession();
        check("scan-claim", AetherEngine.claimScan(s1)
            && !AetherEngine.claimScan(s2)
            && AetherEngine.SCAN_ACTIVE.get());
        s1.cancel();
        check("scan-cancel-no-late-result",
            !s1.record("162.159.192.1:443", 50) && !s1.hasResult());
        check("scan-claim-release-owner",
            AetherEngine.releaseScanClaim(s1)
            && !AetherEngine.SCAN_ACTIVE.get());
        check("scan-claim-new-after-cancel",
            AetherEngine.claimScan(s2));
        check("scan-claim-late-cleanup-safe",
            !AetherEngine.releaseScanClaim(s1)
            && AetherEngine.SCAN_ACTIVE.get());
        check("scan-claim-final-release",
            AetherEngine.releaseScanClaim(s2)
            && !AetherEngine.SCAN_ACTIVE.get());

        // 3. Engine stop port-free wait (real check, bounded).
        java.net.ServerSocket srv = new java.net.ServerSocket(
            0, 1, java.net.InetAddress.getByName("127.0.0.1"));
        int busyPort = srv.getLocalPort();
        check("port-busy-detected", !AetherEngine.portFree(busyPort)
            && !AetherEngine.waitPortsFree(
                new int[]{busyPort}, 300));
        srv.close();
        check("port-free-after-close", AetherEngine.portFree(busyPort)
            && AetherEngine.waitPortsFree(new int[]{busyPort}, 3000));

        // 4. reverse+h3 visible normalization.
        AetherEditor.Fields rf = new AetherEditor.Fields();
        rf.protocol = "masque"; rf.psiphon = "reverse";
        rf.transport = "h3"; rf.opener = "auto";
        check("reverse-normalizes-h2",
            AetherEditor.normalizeReverseCombo(rf)
            && "h2".equals(rf.transport) && "off".equals(rf.opener));
        Profile rp = new Profile();
        rp.protocol = "aether";
        rp.params.put("protocol", "masque");
        rp.params.put("psiphon", "reverse");
        rp.params.put("transport", "h3");
        AetherEditor.Fields shown = AetherEditor.fromProfile(rp);
        check("reverse-display-h2", "h2".equals(shown.transport));
        Profile saved = AetherEditor.toProfile(shown, null);
        check("reverse-saved-matches-display",
            "h2".equals(saved.param("transport"))
            && AetherEngine.buildArgs(saved, "<native>", "<data>")
                .contains("--h2"));
        check("reverse-visible-groups",
            AetherEditor.visibleGroups("masque", "h3", "reverse", false)
                .contains("fragment")
            && !AetherEditor.visibleGroups("masque", "h3", "reverse", false)
                .contains("opener"));

        // 5. Exit-country in reverse: never derived from carrier.
        check("exit-reverse-not-via-psiphon",
            !AetherEngine.psiphonRegionFromExitLoc("reverse")
            && AetherEngine.psiphonRegionFromExitLoc("chain")
            && AetherEngine.psiphonRegionFromExitLoc("only")
            && AetherEngine.psiphonRegionFromExitLoc("off"));
        ExitInfo.Result noCountry = ExitInfo.parse("ip=203.0.113.9\n");
        check("exit-unknown-honest", noCountry.hasIp()
            && noCountry.country.isEmpty()
            && "203.0.113.9".equals(noCountry.display()));

        // 6. Numeric private spellings + dns.hosts rejection.
        check("numeric-private-spellings",
            Routing.isPrivateIp("2130706433")
            && Routing.isPrivateIp("0x7f000001")
            && Routing.isPrivateIp("0177.0.0.1")
            && Routing.isPrivateIp("127.1")
            && Routing.isPrivateIp("3232235521")
            && !Routing.isPrivateIp("134744072")
            && !Routing.isPrivateIp("8.8.8.8"));
        java.util.Map<String, Object> cfg = new java.util.LinkedHashMap<>();
        java.util.Map<String, Object> dns = new java.util.LinkedHashMap<>();
        java.util.Map<String, Object> hosts = new java.util.LinkedHashMap<>();
        hosts.put("a.example", "2130706433");
        hosts.put("b.example", "192.168.1.1");
        hosts.put("c.example", "8.8.8.8");
        dns.put("hosts", hosts);
        cfg.put("dns", dns);
        XrayConfig.sanitizeCustomDns(cfg, new XrayConfig.Options());
        @SuppressWarnings("unchecked")
        java.util.Map<String, Object> hostsAfter =
            (java.util.Map<String, Object>)
                ((java.util.Map<String, Object>) cfg.get("dns"))
                    .get("hosts");
        check("dns-hosts-private-rejected",
            !hostsAfter.containsKey("a.example")
            && !hostsAfter.containsKey("b.example")
            && hostsAfter.containsKey("c.example"));
        // Changed vpnIfaceAddr: clamp is the single TUN source.
        XrayConfig.Options o = new XrayConfig.Options();
        o.tunAddrV4 = "10.9.8.5";
        check("tunaddr-changed-kept",
            "10.9.8.5".equals(XrayConfig.clampOptions(o).tunAddrV4));
        o.tunAddrV4 = "8.8.8.8";
        check("tunaddr-public-clamped",
            "172.19.0.1".equals(XrayConfig.clampOptions(o).tunAddrV4));

        // Home traffic like before + scrollable home (owner):
        // rows duration|ping|download, upload|traffic(1.4),
        // exit IP full width; whole home page scrolls.
        String main = "";
        for (String base : new String[]{".", "source",
                System.getProperty("user.home")
                    + "/workspace/projects/icyng/source"}) {
            java.io.File mf = new java.io.File(base
                + "/app/src/main/java/com/ali/icyng/MainActivity.java");
            if (mf.exists()) {
                main = new String(java.nio.file.Files.readAllBytes(
                    mf.toPath()), "UTF-8");
                break;
            }
        }
        check("home-traffic-rows-like-before",
            main.contains("int[][] statRows = {{0, 1, 2}, {3, 4}}")
            && main.contains("i == 4 ? 1.4f : 1f"));
        check("home-traffic-six-values",
            main.contains("R.string.stat_duration, R.string.stat_ping")
            && main.contains("R.string.stat_download, R.string.stat_upload")
            && main.contains("R.string.stat_traffic")
            && main.contains("R.string.stat_exit"));
        check("home-scrollable",
            main.contains("scroll.setFillViewport(true);")
            && main.contains("mainScroll = scroll;")
            && !main.contains("mainScroll = null;")
            && !main.contains("Fixed home"));
        check("no-status-cap-string",
            !main.contains("status_elapsed_cap"));
        // GitHub update: real repo default + real check URL.
        check("update-default-repo",
            "fittxni/IcyNG".equals(Updater.DEFAULT_REPO)
            && Updater.isValidRepo(Updater.DEFAULT_REPO)
            && "https://api.github.com/repos/fittxni/IcyNG/releases/latest"
                .equals(Updater.latestUrl(Updater.DEFAULT_REPO))
            && main.contains("Updater.DEFAULT_REPO"));

        System.out.println("V247: "+passed+" passed, "+failed+" failed");
        if(failed>0) System.exit(1);
    }
}
