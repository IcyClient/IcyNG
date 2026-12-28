package com.ali.icyng;

import java.util.List;

/** Synthetic engine tests: aether args, dialMode grammar/config, tools. */
public class EngineTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }

    public static void main(String[] args) throws Exception {
        // aether:// -> CLI args full mapping
        Profile a = Profile.parse("aether://x?protocol=gool&scan=thorough"
                + "&psiphon=reverse&psiphon_mode=cdn&psiphon_region=DE"
                + "&handshake_via=US&opener=stun&httpVersion=h2&fragment=true"
                + "&ech=auto&masque_sni=example.org&exit_loc=US&peer=1.2.3.4:443"
                + "&team=myteam&noize=gfw#A");
        List<String> cli = AetherEngine.buildArgs(a, "/data/native", "/data/files/aether");
        String joined = String.join(" ", cli);
        check("aether args bind+native", joined.contains("--bind 127.0.0.1:1819")
                && joined.contains("--native-lib-dir /data/native")
                && joined.contains("libpsiphon.so"));
        check("aether args protocol/scan/psiphon", joined.contains("--protocol gool")
                && joined.contains("--scan thorough")
                && joined.contains("--psiphon-reverse")
                && joined.contains("--psiphon-mode cdn")
                && joined.contains("--psiphon-region DE"));
        // Engine refuses --handshake-via with --psiphon-reverse/--h2:
        // it must be dropped there, never passed through to fail.
        check("aether args handshake/reverse-h2/fragment", !joined.contains("--handshake-via")
                && !joined.contains("--opener") && joined.contains("--h2")
                && !joined.contains("--h3") && joined.contains("--fragment"));
        check("aether args ech/sni/exit/peer/team", joined.contains("--ech auto")
                && joined.contains("--masque-sni example.org")
                && joined.contains("--exit-loc US")
                && joined.contains("--peer 1.2.3.4:443")
                && joined.contains("--team myteam")
                && joined.contains("--noize gfw"));

        // Default editor profile -> engine args (ECH off, opener auto).
        AetherEditor.Fields def = new AetherEditor.Fields();
        String defArgs = String.join(" ", AetherEngine.buildArgs(
                AetherEditor.toProfile(def, null), "/n", "/s"));
        check("aether default args", defArgs.contains("--protocol masque")
                && defArgs.contains("--scan turbo")
                && defArgs.contains("--opener auto")
                && defArgs.contains("--ip both")
                && defArgs.contains("--h3")
                && !defArgs.contains("--ech")
                && !defArgs.contains("--masque-sni"));
        // Chain shapes exit on their own SOCKS bind, reverse on h2.
        Profile psiChain = Profile.parse(
                "aether://x?protocol=masque&psiphon=chain#x");
        Profile psiRev = Profile.parse(
                "aether://x?protocol=masque&transport=h3&opener=stun"
                + "&psiphon=reverse#x");
        String revArgs = String.join(" ",
                AetherEngine.buildArgs(psiRev, "/n", "/s"));
        check("aether chain ports", AetherEngine.socksPortFor(psiChain) == 1821
                && AetherEngine.socksPortFor(psiRev) == 1819);
        check("aether reverse forces h2", revArgs.contains("--h2")
                && !revArgs.contains("--h3")
                && !revArgs.contains("--opener")
                && revArgs.contains("--psiphon-reverse"));

        // Legacy tor param is dropped, never applied to the engine.
        Profile legacy = Profile.parse(
                "aether://x?protocol=masque&tor=only#x");
        String legacyArgs = String.join(" ",
                AetherEngine.buildArgs(legacy, "/n", "/s"));
        check("legacy tor dropped", !legacyArgs.contains("--tor")
                && AetherEngine.socksPortFor(legacy) == 1819);

        // Standalone Psiphon
        Profile psi = Profile.parse("psiphon://x?region=NL&mode=cdn#P");
        String psiArgs = String.join(" ",
                AetherEngine.buildArgs(psi, "/n", "/s"));
        check("psiphon standalone args", psi != null && psi.isConnectable()
                && psiArgs.contains("--psiphon-only")
                && psiArgs.contains("--psiphon-region NL")
                && psiArgs.contains("--psiphon-mode cdn"));

        // dialMode grammar
        check("dialmode oob", AntiDpi.isValidDialMode("oob.4.1")
                && AntiDpi.isValidDialMode("oob.6.1-3"));
        check("dialmode ttl", AntiDpi.isValidDialMode("ttl.64")
                && AntiDpi.isValidDialMode("ttl.4.64")
                && !AntiDpi.isValidDialMode("ttl.999"));
        check("dialmode decoy222 full", AntiDpi.isValidDialMode(
                "Decoy222.strict.transmitfile.cut3.swap.64.www.example.org")
                && AntiDpi.isValidDialMode("Decoy222.hello.md5.example.com")
                && !AntiDpi.isValidDialMode("Decoy222.strict."));
        check("dialmode bogus", !AntiDpi.isValidDialMode("bogus.1"));

        // dialMode in config sockopt + fragment conflict
        Profile v = Profile.parse("vless://11111111-2222-3333-4444-555555555555"
                + "@example.com:443?security=tls&sni=example.com"
                + "&dialMode=Decoy222.strict.swap.64.www.example.org#x");
        String cfg = XrayConfig.build(v, new XrayConfig.Options());
        check("dialmode sockopt in config",
                cfg.contains("\"dialMode\":\"Decoy222.strict.swap.64.www.example.org\""));
        check("xray config is valid json", MiniJson.parseObject(cfg).containsKey("outbounds")
                && MiniJson.parseObject(cfg).containsKey("routing"));
        check("vless encryption defaults to none for current core",
                cfg.contains("\"encryption\":\"none\""));
        XrayConfig.Options o = new XrayConfig.Options();
        o.antiDpi.fragmentEnabled = true;
        boolean threw = false;
        try { XrayConfig.build(v, o); }
        catch (IllegalArgumentException e) { threw = e.getMessage().contains("fragment"); }
        check("dialmode+fragment rejected", threw);

        // Ali's 4 config types regression (synthetic): WS, MAX reality,
        // XHTTP+REALITY, HY2 salamander+pin
        Profile ws = Profile.parse("vless://11111111-2222-3333-4444-555555555555"
                + "@example.com:26101?type=ws&security=tls&sni=example.com&path=%2Fws#WS");
        check("regression WS", XrayConfig.build(ws, new XrayConfig.Options())
                .contains("\"network\":\"ws\""));
        Profile max = Profile.parse("vless://11111111-2222-3333-4444-555555555555"
                + "@example.com:27085?security=reality&sni=www.example.org&fp=chrome"
                + "&pbk=FAKEPBK&sid=abcd&flow=xtls-rprx-vision#MAX");
        check("regression MAX reality", XrayConfig.build(max, new XrayConfig.Options())
                .contains("\"security\":\"reality\""));
        Profile xh = Profile.parse("vless://11111111-2222-3333-4444-555555555555"
                + "@example.com:27086?type=xhttp&security=reality&sni=www.example.org"
                + "&pbk=FAKEPBK&sid=abcd&mode=auto#XH");
        check("regression XHTTP reality", XrayConfig.build(xh, new XrayConfig.Options())
                .contains("\"network\":\"xhttp\""));
        Profile hy2 = Profile.parse("hysteria2://pass@example.com:27087"
                + "?sni=example.com&obfs=salamander&obfs-password=secret"
                + "&pinSHA256=abcd#HY2");
        check("regression HY2 salamander+pin", XrayConfig.build(hy2, new XrayConfig.Options())
                .contains("salamander"));

        // Socks hop config (engine) + port clash guard
        XrayConfig.Options hopO = new XrayConfig.Options();
        hopO.socksPort = 1819;
        String hop = XrayConfig.buildSocksHop(1819, hopO);
        check("socks hop config", hop.contains("\"protocol\":\"socks\"")
                && hop.contains("\"port\":1819") && hop.contains("10808"));

        // Advanced core + split DNS
        XrayConfig.Options adv = new XrayConfig.Options();
        adv.logLevel = "debug";
        adv.domainStrategy = "AsIs";
        adv.sniffingRouteOnly = true;
        adv.splitDns.add("domain:example.com=8.8.8.8");
        String advCfg = XrayConfig.build(ws, adv);
        check("advanced core settings", advCfg.contains("\"loglevel\":\"debug\"")
                && advCfg.contains("\"domainStrategy\":\"AsIs\"")
                && advCfg.contains("\"routeOnly\":true"));
        check("split dns", advCfg.contains("\"domains\":[\"domain:example.com\"]")
                && advCfg.contains("\"skipFallback\":true"));

        // QA sweep: malformed parser inputs never crash
        String[] malformed = {"", "vless://", "vless://@:", "vmess://!!!",
                "ss://", "hysteria2://", "aether://?protocol=bogus",
                "wireguard://x@y:99999", "trojan://x@", "socks://",
                "masque://", "psiphon://", "http://",
                "vless://uuid@host:notaport?security=tls",
                "ss://2022-blake3-aes-128-gcm:short@host:8388"};
        boolean noCrash = true;
        for (String m : malformed) {
            try {
                Profile mp = Profile.parse(m);
                if (mp != null) { mp.connectability(); mp.unsafeReasons(); }
                Profile.parseImport(m);
            } catch (Throwable t) { noCrash = false; }
        }
        check("malformed inputs no crash", noCrash);
        // ML-KEM encryption '+' preserved (MAX)
        Profile mlkem = Profile.parse("vless://11111111-2222-3333-4444-555555555555"
                + "@example.com:443?security=reality&encryption=mlkem768x25519plus.native.0rtt.Ab+C%2Fd"
                + "&pbk=FAKE&sid=ab#MLKEM");
        check("ml-kem plus preserved", mlkem != null
                && mlkem.param("encryption").contains("Ab+C/d"));
        // Store codec corruption tolerated
        check("store decode garbage", StoreData.decode("{{{not json").profiles.isEmpty()
                && StoreData.decode("").profiles.isEmpty()
                && StoreData.decode(null).profiles.isEmpty());

        // Updater: version compare, asset selection, hash verify
        check("version compare", Updater.compareVersions("v2.1.0", "2.0") > 0
                && Updater.compareVersions("2.0", "v2.0.0") == 0
                && Updater.compareVersions("1.9", "2.0") < 0);
        check("repo validation", Updater.isValidRepo("ali/icyng")
                && !Updater.isValidRepo("") && !Updater.isValidRepo("noslash"));
        String relJson = "{\"tag_name\":\"v2.1.0\",\"name\":\"IcyNG 2.1\","
                + "\"body\":\"notes\",\"assets\":["
                + "{\"name\":\"IcyNG-universal.apk\",\"browser_download_url\":\"https://x/u.apk\",\"size\":100},"
                + "{\"name\":\"IcyNG-arm64-v8a.apk\",\"browser_download_url\":\"https://x/a.apk\",\"size\":50,"
                + "\"digest\":\"sha256:abc123\"}]}";
        Updater.Release rel = Updater.parseRelease(relJson);
        check("release parse", "v2.1.0".equals(rel.tag) && rel.assets.size() == 2);
        check("asset selection abi", "IcyNG-arm64-v8a.apk".equals(
                Updater.selectAsset(rel, "arm64-v8a").name));
        check("asset selection universal fallback", "IcyNG-universal.apk".equals(
                Updater.selectAsset(rel, "x86").name));
        check("expected sha from digest", "abc123".equals(
                Updater.expectedSha256(rel.assets.get(1), null)));
        check("expected sha from sums", "a".repeat(64).equals(Updater.expectedSha256(
                rel.assets.get(0), "a".repeat(64) + "  IcyNG-universal.apk\n")));
        java.io.File tmpApk = java.io.File.createTempFile("icyng", ".apk");
        java.nio.file.Files.write(tmpApk.toPath(), "hello".getBytes("UTF-8"));
        check("sha256 verify", Updater.verifySha256(tmpApk,
                "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
                && !Updater.verifySha256(tmpApk, "00"));
        tmpApk.delete();

        // Geo data: atomic install + rollback
        java.io.File geoDir = java.nio.file.Files.createTempDirectory("geo").toFile();
        java.io.File bundled = new java.io.File(geoDir, "geoip.dat");
        java.nio.file.Files.write(bundled.toPath(), "bundled".getBytes("UTF-8"));
        java.io.File downloaded = new java.io.File(geoDir, "dl.dat");
        java.nio.file.Files.write(downloaded.toPath(), "hello".getBytes("UTF-8"));
        String helloSha = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        check("geo install rejects bad hash",
                !GeoUpdate.installGeo(geoDir, "geoip.dat", downloaded, "00")
                && "bundled".equals(new String(java.nio.file.Files.readAllBytes(
                        bundled.toPath()), "UTF-8")));
        check("geo install verified atomic",
                GeoUpdate.installGeo(geoDir, "geoip.dat", downloaded, helloSha)
                && "hello".equals(new String(java.nio.file.Files.readAllBytes(
                        bundled.toPath()), "UTF-8"))
                && GeoUpdate.isGeoUpdated(geoDir, "geoip.dat"));
        check("geo rollback to bundled",
                GeoUpdate.rollbackGeo(geoDir, "geoip.dat")
                && "bundled".equals(new String(java.nio.file.Files.readAllBytes(
                        bundled.toPath()), "UTF-8"))
                && !GeoUpdate.isGeoUpdated(geoDir, "geoip.dat"));

        // Geo pair atomic: one bad hash installs neither
        java.io.File pairDir = java.nio.file.Files.createTempDirectory("geopair").toFile();
        java.nio.file.Files.write(new java.io.File(pairDir, "geoip.dat").toPath(),
                "old-ip".getBytes("UTF-8"));
        java.nio.file.Files.write(new java.io.File(pairDir, "geosite.dat").toPath(),
                "old-site".getBytes("UTF-8"));
        java.io.File dlIp = new java.io.File(pairDir, "dl-ip");
        java.io.File dlSite = new java.io.File(pairDir, "dl-site");
        java.nio.file.Files.write(dlIp.toPath(), "hello".getBytes("UTF-8"));
        java.nio.file.Files.write(dlSite.toPath(), "hello".getBytes("UTF-8"));
        check("geo pair rejects one bad hash",
                !GeoUpdate.installGeoPair(pairDir, dlIp, helloSha, dlSite, "00")
                && "old-ip".equals(new String(java.nio.file.Files.readAllBytes(
                        new java.io.File(pairDir, "geoip.dat").toPath()), "UTF-8")));
        check("geo pair installs both",
                GeoUpdate.installGeoPair(pairDir, dlIp, helloSha, dlSite, helloSha)
                && GeoUpdate.isGeoUpdated(pairDir, "geoip.dat")
                && GeoUpdate.isGeoUpdated(pairDir, "geosite.dat"));

        // Exit-node dialMode/finalMask really reach the hop outbound.
        Profile eng = new Profile();
        eng.protocol = "aether";
        eng.params.put("exit_dialmode", "Decoy222.auto.chatgpt.com");
        eng.params.put("exit_finalmask", "{\"tcp\":[{\"type\":\"fragment\",\"settings\":{\"packets\":\"tlshello\"}}]}");
        String hopCfg = XrayConfig.buildSocksHop(1819, new XrayConfig.Options(), eng);
        check("exit dialMode applied", hopCfg.contains("\"dialMode\":\"Decoy222.auto.chatgpt.com\""));
        check("exit finalMask applied", hopCfg.contains("\"finalmask\"") && hopCfg.contains("tlshello"));
        boolean fmRejected = false;
        try { XrayConfig.validatedFinalMask("{\"evil\":[]}"); }
        catch (IllegalArgumentException e) { fmRejected = true; }
        check("exit finalMask allowlist", fmRejected);
        AntiDpi spoof = new AntiDpi();
        spoof.dialMode = "Decoy222"; spoof.decoySni = "chatgpt.com"; spoof.decoyMethod = "swap";
        check("global SNI spoofing builds dialMode",
                spoof.buildDialMode().startsWith("Decoy222.") && spoof.buildDialMode().endsWith("chatgpt.com"));

        // Session ping semantics: unknown (-2, UI "—") is not failed
        // (-1, shown exactly); a stale stored ping is never the live one.
        check("ping unknown != failed", Health.PING_UNKNOWN == -2
                && Health.PING_FAILED == -1);
        // 4375ms regression: two dead endpoints (3000+1175) then a
        // 200ms success must report 200, not the cumulative 4375.
        check("probe ping = successful attempt only",
                Health.firstSuccessfulAttemptMs(
                        new long[]{3000, 1175, 200},
                        new boolean[]{false, false, true}) == 200);
        check("probe ping first success wins",
                Health.firstSuccessfulAttemptMs(
                        new long[]{154, 900},
                        new boolean[]{true, true}) == 154);
        check("probe ping all failed = -1",
                Health.firstSuccessfulAttemptMs(
                        new long[]{3000, 3000, 3000},
                        new boolean[]{false, false, false}) == -1
                && Health.firstSuccessfulAttemptMs(null, null) == -1);

        // Stats speed: real elapsed time, never an assumed 1s tick.
        check("speed uses elapsed", Health.speedBytesPerSec(2000, 2000) == 1000
                && Health.speedBytesPerSec(1500, 500) == 3000
                && Health.speedBytesPerSec(1000, 3000) == 333);
        check("speed zero stays zero", Health.speedBytesPerSec(0, 1000) == 0
                && Health.speedBytesPerSec(5000, 0) == 0
                && Health.speedBytesPerSec(-10, 1000) == 0);
        // Stats parsing: proxy/proxy-* only; chain/direct excluded (no
        // double count), negative reset artifacts ignored, case/space
        // tolerant.
        long[] mixed = Health.sumProxyStats(
                "proxy,uplink,100; Proxy-1 , DOWNLINK , 50;"
                + "proxy,downlink,-999;chain,downlink,777;direct,downlink,888");
        check("stats sum proxy only hardened", mixed[0] == 100 && mixed[1] == 50);
        check("stats has proxy tag", Health.statsHasProxyTag("proxy-0,uplink,1")
                && Health.statsHasProxyTag("direct,uplink,1;proxy,downlink,2")
                && !Health.statsHasProxyTag("direct,uplink,1;chain,downlink,2")
                && !Health.statsHasProxyTag("")
                && !Health.statsHasProxyTag(null));
        // Aether/SingBox socks-hop config really carries stats for the
        // proxy outbound, so its traffic is counted (not silently 0).
        check("socks hop stats enabled", hopCfg.contains("\"stats\":{}")
                && hopCfg.contains("\"statsOutboundDownlink\":true")
                && hopCfg.contains("\"tag\":\"proxy\""));

        // Exit-node user config: exit outbound dials through engine hop.
        Profile exitCfg = new Profile();
        exitCfg.protocol = "vless"; exitCfg.name = "Synthetic exit";
        exitCfg.address = "example.com"; exitCfg.port = 443;
        exitCfg.credential = "00000000-0000-4000-8000-000000000001";
        exitCfg.params.put("security", "tls");
        exitCfg.params.put("type", "tcp");
        Profile eng2 = new Profile();
        eng2.protocol = "aether";
        eng2.params.put("fingerprint", "chrome120");
        XrayConfig.Options o2 = new XrayConfig.Options();
        o2.targetStrategy = "ForceIPv4v6";
        o2.dnsInsideTunnel = false;
        String exitHopCfg = XrayConfig.buildSocksHop(1819, o2, eng2, exitCfg);
        check("exit-node config outbound", exitHopCfg.contains("example.com")
                && exitHopCfg.contains("\"dialerProxy\":\"chain\"")
                && exitHopCfg.contains("127.0.0.1"));
        check("exit-node fingerprint applied",
                exitHopCfg.contains("\"fingerprint\":\"chrome\""));
        check("targetStrategy applied",
                exitHopCfg.contains("\"targetStrategy\":\"ForceIPv4v6\""));
        check("dns outside tunnel routes direct",
                exitHopCfg.contains("\"port\":\"53\",\"outboundTag\":\"direct\""));
        String dnsInCfg = XrayConfig.buildSocksHop(1819,
                new XrayConfig.Options(), eng2);
        check("dns inside tunnel default",
                dnsInCfg.contains("\"port\":\"53\",\"outboundTag\":\"dns-out\""));
        // Tactics mode reaches engine args.
        Profile tac = new Profile();
        tac.protocol = "aether";
        tac.params.put("psiphon", "only");
        tac.params.put("psiphon_tactics_mode", "off");
        check("tactics off overlay", AetherEngine.buildArgs(tac, "/native",
                "/data/aether").contains("--psiphon-config"));
        Profile tacAuto = new Profile();
        tacAuto.protocol = "aether";
        tacAuto.params.put("psiphon", "only");
        check("tactics automatic no overlay", !AetherEngine.buildArgs(
                tacAuto, "/native", "/data/aether")
                .contains("--psiphon-config"));

        Profile peerCfg = new Profile();
        peerCfg.protocol = "aether";
        peerCfg.address = "162.159.198.1"; peerCfg.port = 443;
        check("editor address/port reaches --peer",
                AetherEngine.buildArgs(peerCfg, "/native", "/data/aether")
                        .contains("162.159.198.1:443"));

        // PattNG core settings applied in generated config
        Profile v3 = Profile.parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com#V");
        XrayConfig.Options o3 = new XrayConfig.Options();
        o3.preferIpv6 = true; o3.dnsParallel = true; o3.dnsServeStale = true;
        o3.dnsHosts = "a.example=1.2.3.4"; o3.proxyUser = "u1"; o3.proxyPass = "p1";
        o3.socksUdp = false; o3.directDns = "9.9.9.9"; o3.lanShare = true;
        String cfg3 = XrayConfig.build(v3, o3, true);
        check("patt settings dns", cfg3.contains("UseIPv6")
                && cfg3.contains("\"enableParallelQuery\":true")
                && cfg3.contains("\"serveStale\":true")
                && cfg3.contains("a.example") && cfg3.contains("9.9.9.9"));
        // Corrected v2.26: credentials authenticate LAN inbounds only;
        // loopback stays noauth so the internal probe can connect.
        check("patt settings proxy auth/udp", cfg3.contains("\"auth\":\"password\"")
                && cfg3.contains("\"auth\":\"noauth\"")
                && cfg3.contains("u1") && cfg3.contains("\"udp\":false"));
        o2.localProxy = false;
        // Corrected v2.24: internal loopback SOCKS always exists
        // (connect probe); localProxy=false drops only HTTP inbound.
        String lpOff = XrayConfig.build(v, o2, true);
        check("patt local proxy off", lpOff.contains("socks-in")
                && !lpOff.contains("http-in"));

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
}
