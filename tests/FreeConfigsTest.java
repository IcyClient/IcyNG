package com.ali.icyng;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Synthetic-only tests: free multi-source cache, MITM/Serverless
 *  detection, personal CA generation. No real server is contacted. */
public class FreeConfigsTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }
    static final String UUID = "11111111-2222-3333-4444-555555555555";
    static String link(String host, String name) {
        return "vless://" + UUID + "@" + host
                + ":443?security=tls&sni=" + host + "#" + name;
    }

    public static void main(String[] args) throws Exception {
        // --- sources: verified list, default Patterniha only
        check("3 verified sources", FreeConfigs.SOURCES.length == 3);
        check("default enabled is patterniha only",
                FreeConfigs.enabledSources("").size() == 1
                && FreeConfigs.enabledSources("").get(0).id.equals("patterniha"));
        check("enable two sources",
                FreeConfigs.enabledSources("patterniha,psg").size() == 2);
        check("unknown csv enables no source (audit v2.30)",
                FreeConfigs.enabledSources("nope").isEmpty());
        check("all sources MIT + https",
                Arrays.stream(FreeConfigs.SOURCES).allMatch(s ->
                        s.license.equals("MIT") && s.url.startsWith("https://")));

        // --- due logic (24h)
        long now = 1_000_000_000_000L;
        check("never fetched is due", FreeConfigs.isDue(0, now));
        check("23h not due", !FreeConfigs.isDue(now - 23L * 3600_000, now));
        check("24h due", FreeConfigs.isDue(now - 24L * 3600_000, now));

        // --- parse body with comment headers (real source format)
        String body = "#profile-title: Free-Configs\n"
                + "#profile-update-interval: 1\n\n"
                + "# 2 configs\n"
                + link("a.example.com", "A") + "\n"
                + link("b.example.com", "B") + "\n"
                + link("a.example.com", "A-dup") + "\n"
                + "not-a-config\n";
        List<Profile> cache = FreeConfigs.parseBody(body);
        check("parse skips comments/dupes/invalid", cache.size() == 2);
        check("cache marked non-manual + source label",
                !cache.get(0).manual
                && cache.get(0).subscription.equals("free:patterniha")
                && cache.get(0).subscriptionId.isEmpty());

        // --- multi-source dedupe + provenance
        List<Profile> srcB = FreeConfigs.parseBody(
                link("a.example.com", "A-from-B") + "\n"
                + link("c.example.com", "C"),
                FreeConfigs.sourceById("barryfar"));
        List<Profile> fresh = new ArrayList<>(cache);
        fresh.addAll(srcB);
        cache.get(0).pingMs = 111;
        cache.get(0).lastPingKind = "real";
        List<Profile> merged = FreeConfigs.mergeCache(cache, fresh);
        check("dedupe across sources", merged.size() == 3);
        Profile a = merged.get(0);
        check("first source wins + also-in recorded",
                a.subscription.equals("free:patterniha")
                && a.param("freeAlsoIn").contains("barry-far"));
        check("ping cleared across refresh", a.pingMs == -2
                && a.tcpPingMs == -2 && a.lastPingKind.isEmpty());

        // --- add only on user choice, dedupe vs main list
        List<Profile> main = new ArrayList<>();
        main.add(Profile.parse(link("c.example.com", "Mine")));
        FreeConfigs.AddResult r = FreeConfigs.addChosen(main, merged);
        check("add chosen dedupes existing", r.added == 2 && r.duplicates == 1);
        check("added become manual with provenance",
                main.get(1).manual
                && main.get(1).subscription.equals("free:patterniha"));
        check("cache entry not mutated by add", !merged.get(0).manual);
        FreeConfigs.AddResult r2 = FreeConfigs.addChosen(main, merged);
        check("re-add adds nothing", r2.added == 0 && r2.duplicates == 3);

        // --- cache round-trip through StoreData (separate from profiles)
        StoreData.Data d = new StoreData.Data();
        d.freeProfiles = merged;
        d.freeUpdatedAt = now;
        StoreData.Data back = StoreData.decode(StoreData.encode(d));
        check("free cache survives store round-trip",
                back.freeProfiles.size() == 3 && back.freeUpdatedAt == now
                && back.profiles.isEmpty());

        // --- MITM / Serverless full-config detection (synthetic)
        String mitmJson = "[{\"__Credits__\":{\"donate1\":\"x\"},"
                + "\"remarks\":\"MITM-DomainFronting-v29-fragA\","
                + "\"version\":{\"min\":\"26.11.23\"},"
                + "\"inbounds\":[{\"tag\":\"mixed-in\",\"listen\":\"127.0.0.1\","
                + "\"port\":10808,\"protocol\":\"mixed\"},"
                + "{\"tag\":\"tls-decrypt\",\"listen\":\"127.0.0.1\",\"port\":11666,"
                + "\"protocol\":\"tunnel\",\"streamSettings\":{\"security\":\"tls\","
                + "\"tlsSettings\":{\"certificates\":[{\"usage\":\"issue\","
                + "\"certificateFile\":\"mycert.crt\",\"keyFile\":\"mycert.key\"}]}}}],"
                + "\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"direct\"}]}]";
        List<Profile> mitm = Profile.parseImport(mitmJson);
        check("mitm config parsed", mitm.size() == 1
                && mitm.get(0).isCustomKind("mitm"));
        check("mitm variant + badge", mitm.get(0).badge().equals("MITM fragA"));
        check("mitm core min version kept",
                mitm.get(0).param("coreMinVersion").equals("26.11.23"));
        check("donation credits stripped",
                !mitm.get(0).param("rawConfig").contains("donate"));
        check("mitm ping not applicable", !mitm.get(0).pingApplicable());

        String slJson = "[{\"remarks\":\"Serverless-oob\","
                + "\"inbounds\":[{\"tag\":\"mixed-in\",\"listen\":\"127.0.0.1\","
                + "\"port\":10808,\"protocol\":\"mixed\"}],"
                + "\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"direct\"}]}]";
        List<Profile> sl = Profile.parseImport(slJson);
        check("serverless detected + badge",
                sl.size() == 1 && sl.get(0).isCustomKind("serverless")
                && sl.get(0).badge().equals("Serverless oob"));
        check("serverless ping not applicable", !sl.get(0).pingApplicable());

        // buildCustom must not add a second SOCKS on 10808 (mixed exists)
        XrayConfig.Options o = new XrayConfig.Options();
        String built = XrayConfig.build(mitm.get(0), o, true);
        check("custom keeps mixed 10808, no duplicate socks",
                built.contains("\"mixed\"") && !built.contains("socks-in"));
        check("custom TUN sniffing includes fakedns",
                built.contains("fakedns"));

        // --- personal CA generation (real crypto, synthetic identity)
        CertGen.Generated g = CertGen.generate("IcyNG Test CA");
        check("cert pem shape", g.certPem.startsWith("-----BEGIN CERTIFICATE-----"));
        check("key pem shape", g.keyPem.startsWith("-----BEGIN PRIVATE KEY-----"));
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(g.certPem.getBytes(StandardCharsets.UTF_8)));
        check("cert parses + subject", cert.getSubjectX500Principal()
                .getName().contains("IcyNG Test CA"));
        check("cert is CA", cert.getBasicConstraints() >= 0);
        boolean[] ku = cert.getKeyUsage();
        check("keyUsage keyCertSign", ku != null && ku[5]);
        cert.verify(cert.getPublicKey()); // self-signed signature valid
        check("self-signature verifies", true);
        check("validity window sane",
                cert.getNotAfter().getTime() > System.currentTimeMillis());

        // --- no artificial speed limit + speed optimizations
        Profile vp = Profile.parse(link("fast.example.com", "Fast"));
        XrayConfig.Options so = new XrayConfig.Options();
        so.dnsParallel = true; so.dnsServeStale = true;
        String cfg = XrayConfig.build(vp, so, true);
        check("no throttle/rate-limit fields in engine config",
                !cfg.contains("throttl") && !cfg.contains("rateLimit")
                && !cfg.contains("bandwidth") && !cfg.contains("speedLimit"));
        check("raised connection buffer", cfg.contains("\"bufferSize\":1024"));
        check("happy eyeballs dial", cfg.contains("\"happyEyeballs\"")
                && cfg.contains("\"tryDelayMs\":250"));
        check("dns parallel + serve-stale applied",
                cfg.contains("\"enableParallelQuery\":true")
                && cfg.contains("\"serveStale\":true"));
        check("tun mtu 1400 default", cfg.contains("\"mtu\":1400"));

        check("scan parse masque gateway", AetherEngine.parseEndpointLog(
                "[+] selected MASQUE gateway 162.159.198.2:443 (12ms)")
                .equals("162.159.198.2:443"));
        check("scan parse wg candidate", AetherEngine.parseEndpointLog(
                "[+] wg candidate ok 188.114.97.5:2408").equals("188.114.97.5:2408"));
        check("scan parse ipv6", AetherEngine.parseEndpointLog(
                "[+] selected MASQUE gateway [2606:4700:102::1]:443")
                .equals("[2606:4700:102::1]:443"));
        check("scan parse none", AetherEngine.parseEndpointLog(
                "[*] scan mode=turbo").isEmpty());
        check("scan parse rejects cached/inner/invalid",
                AetherEngine.parseEndpointLog(
                        "[+] cached endpoint 162.159.198.2:443").isEmpty()
                && AetherEngine.parseEndpointLog(
                        "[+] inner endpoint 162.159.198.2:443").isEmpty()
                && AetherEngine.parseEndpointLog(
                        "[+] selected MASQUE gateway 999.1.1.1:99999").isEmpty());
        Profile ae = new Profile(); ae.protocol = "aether";
        ae.params.put("protocol", "masque"); ae.params.put("scan", "turbo");
        check("no auto rescan", AetherEngine.buildArgs(ae,
                "/x", "/y").contains("--no-quick-reconnect")
                && !AetherEngine.buildArgs(ae, "/x", "/y")
                        .contains("--quick-reconnect"));
        check("geo sources default iran", GeoUpdate.sourceById("")
                .label.contains("Iran-v2ray-rules"));
        check("geo sources 3", GeoUpdate.SOURCES.length == 3
                && GeoUpdate.sourceById("loyalsoldier").url("geoip.dat")
                        .contains("Loyalsoldier")
                && GeoUpdate.sourceById("russia").url("geosite.dat")
                        .contains("russia-v2ray-rules-dat"));
        check("geo files list", GeoUpdate.GEO_FILES.length == 4);
        System.out.println("RESULT " + passed + "/" + (passed + failed));
        if (failed > 0) System.exit(1);
    }
}
