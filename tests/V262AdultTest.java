package com.ali.icyng;
public class V262AdultTest {
    static int passed = 0, failed = 0;
    static void check(String n, boolean c) {
        if (c) { passed++; System.out.println("PASS " + n); }
        else { failed++; System.out.println("FAIL " + n); }
    }
    static String res(String path) throws Exception {
        for (String base : new String[]{".", "source",
                System.getProperty("user.home")
                    + "/workspace/projects/icyng/source"}) {
            java.io.File f = new java.io.File(base + path);
            if (f.exists()) return new String(
                java.nio.file.Files.readAllBytes(f.toPath()), "UTF-8");
        }
        return "";
    }
    public static void main(String[] a) throws Exception {
        // +18 preset: real geosite category, block action
        Routing.Rule adult = Routing.presetAdultBlock();
        check("adult-action-block", Routing.ACTION_BLOCK.equals(adult.action));
        check("adult-geosite-porn",
            adult.domains.contains("geosite:category-porn"));
        check("adult-valid", Routing.validate(adult).isEmpty());

        // Normal config: on -> rule present before final proxy rule;
        // off -> absent.
        Profile p = Profile.parse(
            "vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=tls#t");
        XrayConfig.Options on = new XrayConfig.Options();
        on.blockAdult = true;
        String cfgOn = XrayConfig.build(p, on);
        int iAdult = cfgOn.indexOf("geosite:category-porn");
        int iFinal = cfgOn.lastIndexOf("\"outboundTag\":\"proxy\"");
        check("adult-on-in-config", iAdult >= 0 && iAdult < iFinal);
        check("adult-on-blackhole", cfgOn.contains("\"protocol\":\"blackhole\""));
        XrayConfig.Options off = new XrayConfig.Options();
        off.blockAdult = false;
        check("adult-off-absent",
            !XrayConfig.build(p, off).contains("category-porn"));

        // Adult wins over Iran-direct (block rule first).
        XrayConfig.Options both = new XrayConfig.Options();
        both.blockAdult = true;
        both.iranBypass = true;
        String cfgBoth = XrayConfig.build(p, both);
        check("adult-before-iran",
            cfgBoth.indexOf("category-porn") >= 0
                && cfgBoth.indexOf("category-porn")
                    < cfgBoth.indexOf("geosite:category-ir"));

        // Options copy carries the toggle (pool/chain copies).
        check("adult-copy", XrayConfig.shallowCopy(on).blockAdult);

        // Custom config: injected at head, blackhole outbound added,
        // no duplicate on rebuild, absent when off.
        Profile custom = new Profile();
        custom.protocol = "custom";
        custom.params.put("rawConfig", "{\"outbounds\":[{\"tag\":\"proxy\","
            + "\"protocol\":\"freedom\",\"streamSettings\":{\"finalMask\":"
            + "{\"tcp\":[{\"type\":\"fragment\"}]}}}],"
            + "\"routing\":{\"rules\":[]}}");
        String cOn = XrayConfig.build(custom, on);
        check("adult-custom-injected", cOn.contains("geosite:category-porn")
            && cOn.contains("blackhole"));
        check("adult-custom-before-iran",
            !cOn.contains("geosite:category-ir")
                || cOn.indexOf("category-porn")
                    < cOn.indexOf("geosite:category-ir"));
        check("adult-custom-off-absent",
            !XrayConfig.build(custom, off).contains("category-porn"));

        // Toggle UI: Apps tab card + fa/en strings, default off key.
        String main = res("/app/src/main/java/com/ali/icyng/MainActivity.java");
        check("adult-apps-tab", main.contains("adultBlockCard()")
            && main.contains("\"blockAdult\", false"));
        check("adult-string-en", res("/app/src/main/res/values/strings.xml")
            .contains("Block +18 sites"));
        check("adult-string-fa", res("/app/src/main/res/values-fa/strings.xml")
            .contains("مسدودسازی سایت‌های +18"));
        // Backup whitelist carries it; import cannot force it on
        // beyond the user's own backup value.
        check("adult-backup-key",
            res("/app/src/main/java/com/ali/icyng/StoreData.java")
                .contains("\"blockAdult\""));


        // Audit v2.62: scan default off, never --scan off.
        check("scan-default-off",
            "off".equals(new AetherEditor.Fields().scan));
        check("scan-modes-off-first",
            "off".equals(AetherEditor.SCAN_MODES[0]));
        Profile ae = Profile.parse("aether://?protocol=masque#t");
        check("scan-missing-off",
            "off".equals(AetherEditor.fromProfile(ae).scan));

        // Apps & Routing tab: iran/ads/adult toggles there,
        // not in Settings; tab renamed fa/en.
        String main2 = main;
        check("toggles-in-apps-tab",
            main2.contains("adultBlockCard()")
                && main2.indexOf("\"iranBypass\"")
                    > main2.indexOf("View adultBlockCard()")
                && main2.indexOf("\"blockAds\"")
                    > main2.indexOf("View adultBlockCard()"));
        check("tab-renamed-fa", res("/app/src/main/res/values-fa/strings.xml")
            .contains("برنامه‌ها و مسیریابی"));
        check("tab-renamed-en", res("/app/src/main/res/values/strings.xml")
            .contains("Apps &amp; Routing"));
        check("tab-label-autoshrink",
            main2.contains("setAutoSizeTextTypeUniformWithConfiguration"));
        check("root-note-gone",
            !main2.contains("set_root_note")
                && !res("/app/src/main/res/values/strings.xml")
                    .contains("set_root_note"));
        check("best-text-gone",
            !res("/app/src/main/res/values/strings.xml")
                .contains("the best is written"));

        // Updater in-app verify helpers.
        check("signer-same", Updater.sameSigner("AB12", "ab12"));
        check("signer-diff", !Updater.sameSigner("ab12", "cd34"));
        check("signer-empty-reject", !Updater.sameSigner("", ""));
        check("archive-ok", Updater.archiveAcceptable(
            "com.ali.icyng", "com.ali.icyng", 65, 66));
        check("archive-downgrade-reject", !Updater.archiveAcceptable(
            "com.ali.icyng", "com.ali.icyng", 66, 66));
        check("archive-pkg-reject", !Updater.archiveAcceptable(
            "com.ali.icyng", "com.evil", 65, 66));
        check("cert-hash", Updater.certSha256Hex(
            "x".getBytes("UTF-8")).length() == 64);
        check("updater-no-browser",
            !main2.contains("openUpdatePage")
                && main2.contains("downloadAndInstallUpdate"));
        check("install-check-in-source",
            res("/docs/INSTALL-CHECK.md").contains("apksigner"));

        check("flap-backoff-never-stop",
            Health.flapBackoffMs(0) == 0 && Health.flapBackoffMs(2) == 0
                && Health.flapBackoffMs(3) == 30_000L
                && Health.flapBackoffMs(10) == 240_000L);
        check("flap-no-auto-disconnect",
            !res("/app/src/main/java/com/ali/icyng/IcyVpnService.java")
                .contains("log_flap_guard"));

        // Audit: invalid endpoint never counts as fixed.
        Profile bad = Profile.parse("aether://?protocol=masque#t");
        bad.params.put("peer", "-x");
        check("endpoint-dash-invalid",
            !AetherEngine.hasFixedEndpoint(bad)
                && AetherEngine.needsManualScan(bad));
        Profile good = Profile.parse("aether://?protocol=masque#t");
        good.params.put("peer", "1.2.3.4:443");
        check("endpoint-valid-fixed",
            AetherEngine.hasFixedEndpoint(good));
        // Version order in GitHub feed, stable skips pre.
        String atom = "<a href=\"/x/releases/tag/v2.62\"/>"
            + "<a href=\"/x/releases/tag/v2.9\"/>"
            + "<a href=\"/x/releases/tag/v2.63-beta1\"/>";
        check("github-version-order",
            "v2.63-beta1".equals(Updater.tagFromAtom(atom, true))
                && "v2.62".equals(Updater.tagFromAtom(atom, false)));
        check("github-version-numeric",
            Updater.compareVersions("2.62", "2.9") > 0
                && Updater.compareVersions("2.62", "2.62-beta1") > 0);
        // Asset selection deterministic.
        Updater.Release rel = new Updater.Release();
        for (String n : new String[]{"IcyNG-v2.62-lite.apk",
                "IcyNG-v2.62.apk", "IcyNG-v2.62-arm64-v8a_.apk"}) {
            Updater.Asset as = new Updater.Asset(); as.name = n;
            rel.assets.add(as);
        }
        check("asset-plain-exact",
            "IcyNG-v2.62.apk".equals(
                Updater.selectAsset(rel, "").name));
        check("asset-mixed-sep",
            "IcyNG-v2.62-arm64-v8a_.apk".equals(
                Updater.selectAsset(rel, "arm64-v8a").name));

        // PattNG-only Aether params.
        AetherEditor.Fields af = new AetherEditor.Fields();
        af.sni = "x.example.com"; af.ech = true;
        af.obfuscation = "gfw"; af.exitNode = "someid";
        af.decoySni = "y.example.com"; af.dnsInside = false;
        af.psiphonBundled = false; af.psiphonTacticsMode = "off";
        af.handshakePsiphon = true; af.handshakeRegion = "us";
        af.dialMode = "oob.0"; af.exitFinalMask = "{\"tcp\":[]}";
        af.extra.put("masque_sni", "z.example.com");
        Profile ap = AetherEditor.toProfile(af, null);
        boolean clean = true;
        for (String k : new String[]{"masque_sni","ech","obfuscation",
                "exit_dialmode","exit_node","handshake_psiphon",
                "handshake_region","psiphon_bundled",
                "psiphon_tactics_mode","dns_inside","decoy_sni",
                "exit_finalmask"})
            if (ap.params.containsKey(k)) clean = false;
        check("aether-pattng-only", clean
            && "US".equals(ap.param("handshake_via"))
            && "oob.0".equals(ap.param("dialMode"))
            && ap.params.containsKey("finalMask"));
        String mainSrc = res("/app/src/main/java/com/ali/icyng/MainActivity.java");
        check("aether-ui-extras-gone",
            !mainSrc.contains("aeChooser(box, R.string.ae_obfuscation")
            && !mainSrc.contains("aeChooser(box, R.string.ae_exit_node")
            && !mainSrc.contains("R.string.ae_dns_inside, 0")
            && mainSrc.contains("WARP_KEY_MODES"));
        System.out.println("V262AdultTest " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
