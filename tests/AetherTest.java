package com.ali.icyng;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** Synthetic-only Aether/DNST tests. */
public class AetherTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }
    static String enc(String s) { return URLEncoder.encode(s, StandardCharsets.UTF_8); }
    static final String WG_PRIV = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    static final String WG_PUB = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    public static void main(String[] args) throws Exception {
        // Full param preservation incl. psiphon/handshake/opener/scan/dialMode
        String link = "aether://162.159.192.1:2408?protocol=masque&psiphon=chain"
                + "&psiphon_mode=cdn&handshake_via=US&opener=stun&scan=thorough"
                + "&fingerprint=chrome&dialMode=Decoy222&endpoint=162.159.198.2:443"
                + "&futureThing=keepme#Aether-Test";
        Profile a = Profile.parse(link);
        check("aether parse", a != null && "aether".equals(a.protocol));
        check("aether params preserved", a != null
                && "masque".equals(a.param("protocol"))
                && "chain".equals(a.param("psiphon"))
                && "cdn".equals(a.param("psiphon_mode"))
                && "US".equals(a.param("handshake_via"))
                && "stun".equals(a.param("opener"))
                && "thorough".equals(a.param("scan"))
                && "Decoy222".equals(a.dialMode())
                && "keepme".equals(a.param("futureThing")));
        check("aether psiphon connectable via engine",
                a != null && a.isConnectable() && XrayConfig.needsAetherEngine(a));
        // Round-trip
        Profile a2 = Profile.parse(a.toLink());
        check("aether round-trip", a2 != null && a2.params.equals(a.params)
                && a2.id.equals(a.id) && a2.name.equals(a.name));
        check("aether redacted link", !a.redactedLink().contains("keepme") == false
                && a.redactedLink().contains("protocol=masque"));

        // dialMode validation (patched patterniha core applies it)
        check("dialmode known values", Profile.isKnownDialMode("oob")
                && Profile.isKnownDialMode("ttl") && Profile.isKnownDialMode("Decoy222")
                && !Profile.isKnownDialMode("bogusmode"));
        Profile decoy = Profile.parse("aether://example.com:443?protocol=wg&dialMode=decoy"
                + "&privateKey=" + enc(WG_PRIV) + "&publicKey=" + enc(WG_PUB) + "#d");
        check("aether decoy connectable (dialMode on patched core)",
                decoy != null && decoy.isConnectable());

        // Aether wg with enrolled keys -> stock wireguard outbound (+reserved)
        Profile awg = Profile.parse("aether://162.159.192.1:2408?protocol=wg"
                + "&privateKey=" + enc(WG_PRIV) + "&publicKey=" + enc(WG_PUB)
                + "&address=172.16.0.2/32&reserved=35,74,190&mtu=1280#AWG");
        check("aether wg connectable", awg != null && awg.isConnectable());
        String awgCfg = XrayConfig.build(awg, new XrayConfig.Options());
        check("aether wg config", awgCfg.contains("\"protocol\":\"wireguard\"")
                && awgCfg.contains("\"reserved\":[35,74,190]")
                && awgCfg.contains("\"noKernelTun\":true"));

        // Aether masque with enrolled P-256 keys -> stock masque outbound
        Profile amq = Profile.parse("aether://162.159.198.2:443?protocol=masque"
                + "&privateKey=FAKEP256&publicKey=FAKEPUB&address=172.16.0.2/32"
                + "&httpVersion=h2&fingerprint=chrome#AMQ");
        check("aether masque connectable", amq != null && amq.isConnectable());
        String amqCfg = XrayConfig.build(amq, new XrayConfig.Options());
        check("aether masque config", amqCfg.contains("\"protocol\":\"masque\"")
                && amqCfg.contains("\"warp\":{") && amqCfg.contains("\"alpn\":[\"h2\"]"));

        // Missing keys / gool -> engine process path, config signals it
        Profile noKeys = Profile.parse("aether://example.com:443?protocol=masque#nk");
        check("aether missing keys -> engine", noKeys != null && noKeys.isConnectable()
                && XrayConfig.needsAetherEngine(noKeys));
        Profile gool = Profile.parse("aether://example.com:443?protocol=gool#g");
        check("aether gool -> engine", gool != null && gool.isConnectable()
                && XrayConfig.needsAetherEngine(gool));
        boolean threw = false;
        try { XrayConfig.build(gool, new XrayConfig.Options()); }
        catch (IllegalArgumentException e) { threw = e.getMessage().contains("aether-engine-process"); }
        check("aether engine config signal", threw);

        // DNS-tunnel (dnst) is out of PattNG/PattN scope: rejected.
        String dnstLink = "dnst://t.example.com?resolver=1.1.1.1#du";
        check("dnst rejected", Profile.parse(dnstLink) == null
                && Profile.parseImport(dnstLink).isEmpty());
        check("health redact aether link",
                !Health.redact("x " + link + " y").contains("Decoy222"));

        java.util.Map<String, Long> bp = new java.util.LinkedHashMap<>();
        bp.put("DE", 120L); bp.put("NL", 45L); bp.put("GB", -1L);
        check("best-country-lowest-ping",
                "NL".equals(AetherEngine.chooseLowestPingCountry(bp)));
        bp.clear(); bp.put("DE", -1L);
        check("best-country-none", AetherEngine.chooseLowestPingCountry(bp).isEmpty());
        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
}
