package com.ali.icyng;

import java.util.List;

/** Synthetic Aether editor tests: round-trip + invalid combos. */
public class AetherEditorTest {
    static int pass = 0, fail = 0;
    static void ok(String name, boolean cond) {
        if (cond) pass++; else { fail++; System.out.println("FAIL " + name); }
    }

    public static void main(String[] args) {
        AetherEditor.Fields f = new AetherEditor.Fields();
        f.remarks = "Synthetic Aether";
        f.address = "162.159.198.2";
        f.port = 443;
        f.protocol = "masque"; f.transport = "h3";
        f.sni = "auto"; f.ech = true; f.scan = "turbo";
        f.obfuscation = "automatic"; f.fingerprint = "firefox";
        f.opener = "stun"; f.exitNode = "freedom";
        f.dialMode = "Decoy222.auto.chatgpt.com";
        f.psiphon = "off"; f.ipVersion = "both";
        f.extra.put("custom_param", "keep-me");
        ok("default-valid", AetherEditor.validate(f).isEmpty());
        Profile p = AetherEditor.toProfile(f, null);
        String link = p.toLink();
        ok("link-aether", link.startsWith("aether://"));
        Profile back = Profile.parse(link);
        AetherEditor.Fields g = AetherEditor.fromProfile(back);
        ok("roundtrip-remarks", g.remarks.equals("Synthetic Aether"));
        ok("roundtrip-protocol", g.protocol.equals("masque"));
        ok("roundtrip-transport", g.transport.equals("h3"));
        ok("roundtrip-scan", g.scan.equals("turbo"));
        ok("roundtrip-obfuscation", g.obfuscation.equals("automatic"));
        ok("roundtrip-fingerprint", g.fingerprint.equals("firefox"));
        ok("roundtrip-opener", g.opener.equals("stun"));
        ok("roundtrip-dialmode", g.dialMode.equals("Decoy222.auto.chatgpt.com"));
        ok("roundtrip-ip", g.ipVersion.equals("both"));
        ok("roundtrip-extra", "keep-me".equals(g.extra.get("custom_param")));
        String cmd = AetherEditor.previewCommand(f);
        ok("preview-protocol", cmd.contains("--protocol masque"));
        ok("preview-scan", cmd.contains("--scan turbo"));
        ok("preview-no-noize-automatic", !cmd.contains("--noize"));
        ok("preview-opener", cmd.contains("--opener stun"));
        ok("preview-no-secret", !cmd.contains("privateKey"));

        AetherEditor.Fields bad = new AetherEditor.Fields();
        bad.protocol = "wg"; bad.transport = "h2"; bad.ech = true;
        bad.fragment = true; bad.scan = "deep"; bad.sni = "not a host!";
        List<String> e = AetherEditor.validate(bad);
        ok("invalid-transport-protocol", !e.contains("transport-protocol")); // hidden field ignored
        ok("invalid-ech-protocol", !e.contains("ech-protocol"));
        ok("invalid-scan", e.contains("scan"));
        ok("invalid-sni", !e.contains("sni-protocol"));

        AetherEditor.Fields frag = new AetherEditor.Fields();
        frag.protocol = "masque"; frag.transport = "h3"; frag.fragment = true;
        ok("fragment-h3-autocorrect", !AetherEditor.validate(frag).contains("fragment-h2-only"));
        frag.transport = "h2"; frag.opener = "off";
        ok("valid-fragment-h2", AetherEditor.validate(frag).isEmpty());

        AetherEditor.Fields fm = new AetherEditor.Fields();
        fm.exitFinalMask = "not-json";
        ok("invalid-finalmask", AetherEditor.validate(fm).contains("exit-finalmask-json"));
        fm.exitFinalMask = "{\"tcp\":[]}";
        ok("valid-finalmask", AetherEditor.validate(fm).isEmpty());

        // Handshake through Psiphon is independent of Psiphon shape:
        // --handshake-via <CC> on HTTP/3, never --psiphon-reverse.
        AetherEditor.Fields hp = new AetherEditor.Fields();
        hp.handshakePsiphon = true; hp.handshakeRegion = "US";
        ok("handshake-only-valid", AetherEditor.validate(hp).isEmpty());
        ok("handshake-only-cmd",
                AetherEditor.previewCommand(hp).contains("--handshake-via US")
                && !AetherEditor.previewCommand(hp).contains("--psiphon-reverse")
                && !AetherEditor.previewCommand(hp).contains("--psiphon-region"));
        hp.psiphon = "chain"; hp.psiphonRegion = "DE";
        ok("handshake+psiphon-valid", AetherEditor.validate(hp).isEmpty());
        ok("handshake+psiphon-cmd",
                AetherEditor.previewCommand(hp).contains("--handshake-via US")
                && AetherEditor.previewCommand(hp).contains("--psiphon-region DE"));
        hp.psiphon = "reverse";
        ok("invalid-handshake-reverse",
                AetherEditor.validate(hp).contains("handshake-psiphon-reverse"));
        hp.psiphon = "off"; hp.psiphonRegion = ""; hp.transport = "h2";
        hp.opener = "off";
        ok("invalid-handshake-h2",
                AetherEditor.validate(hp).contains("handshake-h2"));
        // Independence round-trip: handshake US on, Psiphon off.
        hp.transport = "h3"; hp.opener = "auto";
        AetherEditor.Fields hg = AetherEditor.fromProfile(
                Profile.parse(AetherEditor.toProfile(hp, null).toLink()));
        ok("handshake-independent-roundtrip", hg.handshakePsiphon
                && "US".equals(hg.handshakeRegion)
                && "off".equals(hg.psiphon) && hg.psiphonRegion.isEmpty());
        // Owner country list only: Off + 28 countries (2026-12-27,
        // supersedes all-ISO). Each as handshake country:
        // valid, --handshake-via <CC> in command, independent of
        // Psiphon off, and round-trips through the link.
        int hsOk = 0;
        for (String cc : AetherEditor.COUNTRIES) {
            AetherEditor.Fields hf = new AetherEditor.Fields();
            hf.handshakePsiphon = true; hf.handshakeRegion = cc;
            hf.psiphon = "off"; hf.psiphonRegion = "";
            boolean good = AetherEditor.validate(hf).isEmpty()
                    && AetherEditor.previewCommand(hf)
                            .contains("--handshake-via " + cc)
                    && !AetherEditor.previewCommand(hf)
                            .contains("--psiphon-region");
            AetherEditor.Fields hr = AetherEditor.fromProfile(
                    Profile.parse(AetherEditor.toProfile(hf, null).toLink()));
            if (good && hr.handshakePsiphon
                    && cc.equals(hr.handshakeRegion)
                    && "off".equals(hr.psiphon)) hsOk++;
        }
        ok("handshake-owner-countries-" + hsOk + "/"
                + AetherEditor.COUNTRIES.length,
                hsOk == AetherEditor.COUNTRIES.length
                        && AetherEditor.COUNTRIES.length == 28
                        && "AU".equals(AetherEditor.COUNTRIES[0])
                        && "US".equals(AetherEditor.COUNTRIES[27])
                        && !AetherEditor.validCountry("IR")
                        && !AetherEditor.validCountry("TR")
                        && AetherEditor.validCountry(""));
        // One handshake section: manual handshake_via migrates to
        // switch+country, duplicate manual field cleared.
        AetherEditor.Fields mf = AetherEditor.fromProfile(Profile.parse(
                "aether://?protocol=masque&handshake_via=DE"));
        ok("handshake-manual-migrated", mf.handshakePsiphon
                && "DE".equals(mf.handshakeRegion) && mf.handshake.isEmpty());
        // WireGuard save must not fail on hidden MASQUE SNI field.
        AetherEditor.Fields wf2 = new AetherEditor.Fields();
        wf2.protocol = "wg"; wf2.sni = "chatgpt.com"; wf2.ech = true;
        wf2.transport = "h2"; wf2.fragment = true;
        ok("wireguard-hidden-sni-valid", AetherEditor.validate(wf2).isEmpty()
                && !AetherEditor.toProfile(wf2, null).toLink().contains("masque_sni"));
        // gool-classic / wiw connectable (audit v2.18)
        for (String pr : new String[]{"gool-classic", "wiw"}) {
            Profile gp = Profile.parse("aether://?protocol=" + pr
                    + "&outer_hop=1.2.3.4:4443&inner_hop=5.6.7.8:4443");
            ok("connectable-" + pr, gp.isConnectable()
                    && AetherEngine.buildArgs(gp, "/tmp", "/tmp")
                            .contains("--wiw-outer"));
        }

        AetherEditor.Fields cc = new AetherEditor.Fields();
        cc.exitCountry = "DE"; cc.psiphon = "chain"; cc.psiphonRegion = "NL";
        ok("country-valid", AetherEditor.validate(cc).isEmpty());
        ok("country-cmd", AetherEditor.previewCommand(cc).contains("--exit-loc DE")
                && AetherEditor.previewCommand(cc).contains("--psiphon-region NL"));
        cc.exitCountry = "DEU";
        ok("country-invalid", AetherEditor.validate(cc).contains("exit-country"));
        cc.exitCountry = ""; cc.psiphon = "off";
        ok("psiphon-region-off-invalid",
                AetherEditor.validate(cc).contains("psiphon-region-off"));


        // Psiphon on/off + every shape: save -> link -> parse -> fields.
        for (String shape : new String[]{"off", "chain", "reverse", "only"}) {
            AetherEditor.Fields pf = new AetherEditor.Fields();
            pf.remarks = "Synthetic Psiphon " + shape;
            pf.protocol = "masque"; pf.transport = "h3";
            pf.psiphon = shape;
            pf.psiphonRegion = "off".equals(shape) ? "" : "DE";
            pf.handshakePsiphon = "chain".equals(shape);
            pf.handshakeRegion = pf.handshakePsiphon ? "US" : "";
            ok("psiphon-" + shape + "-valid", AetherEditor.validate(pf).isEmpty());
            Profile pp = AetherEditor.toProfile(pf, null);
            AetherEditor.Fields pg = AetherEditor.fromProfile(Profile.parse(pp.toLink()));
            ok("psiphon-" + shape + "-roundtrip", shape.equals(pg.psiphon));
            ok("psiphon-" + shape + "-region-roundtrip",
                    pf.psiphonRegion.equals(pg.psiphonRegion));
            ok("psiphon-" + shape + "-handshake-roundtrip",
                    pf.handshakePsiphon == pg.handshakePsiphon);
            String pcmd = AetherEditor.previewCommand(pf);
            if ("off".equals(shape)) {
                ok("psiphon-off-no-flag", !pcmd.contains("--psiphon ") && !pcmd.contains("--psiphon-reverse") && !pcmd.contains("--psiphon-only") && !pcmd.endsWith("--psiphon"));
            } else if ("chain".equals(shape)) {
                ok("psiphon-chain-flag", pcmd.contains("--psiphon")
                        && pcmd.contains("--psiphon-region DE"));
            } else if ("reverse".equals(shape)) {
                ok("psiphon-reverse-flag", pcmd.contains("--psiphon-reverse"));
            } else {
                ok("psiphon-only-flag", pcmd.contains("--psiphon-only") && !pcmd.contains("--protocol"));
            }
        }

        String vless = ManualProfile.buildLink("vless", "Synthetic",
                "example.com", "443", "00000000-0000-4000-8000-000000000001",
                "security=tls&sni=example.com");
        ok("manual-vless", vless.startsWith("vless://")
                && Profile.parseImport(vless).size() == 1);
        String vmess = ManualProfile.buildLink("vmess", "Synthetic",
                "example.com", "443", "00000000-0000-4000-8000-000000000001", "");
        ok("manual-vmess", vmess.startsWith("vmess://")
                && Profile.parseImport(vmess).size() == 1);
        ok("manual-invalid", ManualProfile.buildLink("vless", "x", "",
                "443", "id", "").isEmpty());
        ok("manual-unknown", ManualProfile.buildLink("nope", "x",
                "example.com", "443", "id", "").isEmpty());


        // API fields + Psiphon connection/tactics/CDN/bundled round-trip.
        AetherEditor.Fields af = new AetherEditor.Fields();
        af.protocol = "masque"; af.transport = "h3";
        af.apiAddress = "162.159.137.105"; af.apiSni = "api.example.com";
        af.apiHost = "api.example.com";
        af.psiphon = "chain"; af.psiphonRegion = "DE";
        af.psiphonMode = "cdn";
        af.psiphonTactics = "{\"DisableTactics\":false}";
        af.psiphonCdnIps = "203.0.113.10, 203.0.113.11";
        af.psiphonCdnSni = "cdn.example.com";
        af.psiphonCdnSets = "cloudflare,fastly";
        af.psiphonBundled = true;
        ok("api-psiphon-valid", AetherEditor.validate(af).isEmpty());
        AetherEditor.Fields ag = AetherEditor.fromProfile(
                Profile.parse(AetherEditor.toProfile(af, null).toLink()));
        ok("api-roundtrip", ag.apiAddress.equals("162.159.137.105")
                && ag.apiSni.equals("api.example.com")
                && ag.apiHost.equals("api.example.com"));
        ok("psiphon-deep-roundtrip", ag.psiphonMode.equals("cdn")
                && ag.psiphonCdnSets.equals("cloudflare,fastly")
                && ag.psiphonCdnIps.contains("203.0.113.10")
                && ag.psiphonBundled);
        String acmd = AetherEditor.previewCommand(af);
        ok("api-cmd", acmd.contains("--api-address 162.159.137.105")
                && acmd.contains("--api-sni api.example.com")
                && acmd.contains("--api-host api.example.com"));
        ok("psiphon-deep-cmd", acmd.contains("--psiphon-mode cdn")
                && acmd.contains("--psiphon-cdn-sets cloudflare,fastly")
                && acmd.contains("--psiphon-config")
                && acmd.contains("psiphon-tactics.json"));
        af.apiHost = "not a host!";
        ok("api-host-invalid", AetherEditor.validate(af).contains("api-host"));
        af.apiHost = "api.example.com"; af.psiphonCdnSets = "nope-set";
        ok("cdn-sets-invalid", AetherEditor.validate(af).contains("psiphon-cdn-sets"));
        af.psiphonCdnSets = "cloudflare"; af.psiphonBundled = false;
        ok("bundled-off-explicit", AetherEditor.validate(af)
                .contains("psiphon-bundled-off-unsupported"));
        af.psiphonBundled = true; af.psiphonTactics = "not-json";
        ok("tactics-json-invalid", AetherEditor.validate(af)
                .contains("psiphon-tactics-json"));

        // WARP-in-WARP protocol + Get-new-WARP-keys register modes.
        AetherEditor.Fields wf = new AetherEditor.Fields();
        wf.protocol = "gool-classic"; wf.transport = "h3"; wf.ech = false;
        wf.sni = "auto"; wf.opener = "off";
        ok("wiw-valid", AetherEditor.validate(wf).isEmpty());
        ok("wiw-cmd", AetherEditor.previewCommand(wf).contains("--gool-classic"));
        for (String mode : AetherEngine.WARP_KEY_MODES) {
            java.util.List<String> ra = AetherEngine.registerArgs(mode, "/native", null);
            ok("register-" + mode, ra.contains("--register")
                    && ra.contains(mode));
        }
        ok("register-bad-mode", AetherEngine.warpKeyRegisterValue("nope").isEmpty());
        ok("register-protocol-map", "gool".equals(
                AetherEngine.warpKeyProtocol("gool"))
                && "gool-classic".equals(AetherEngine.warpKeyProtocol("gool-classic")));

        // Per-app explicit issues (never silent all-apps).
        Routing.PerApp pa = new Routing.PerApp();
        pa.mode = Routing.PER_APP_ALLOW;
        ok("perapp-empty-allow", "perapp-empty-allow".equals(
                Routing.perAppIssue(pa, false)));
        pa.packages.add("com.example.app");
        ok("perapp-allow-ok", Routing.perAppIssue(pa, false).isEmpty());
        ok("perapp-proxy-only", "perapp-proxy-only".equals(
                Routing.perAppIssue(pa, true)));
        pa.mode = Routing.PER_APP_DISALLOW; pa.packages.clear();
        ok("perapp-bypass-empty-ok", Routing.perAppIssue(pa, false).isEmpty());
        pa.mode = Routing.PER_APP_OFF;
        ok("perapp-off-ok", Routing.perAppIssue(pa, true).isEmpty());


        // exit-node dialMode SNI spoofing grammar (PattNG pattern).
        AetherEditor.Fields dmf = new AetherEditor.Fields();
        dmf.dialMode = "Decoy222.auto.chatgpt.com";
        ok("dialmode-auto-valid", AetherEditor.validate(dmf).isEmpty());
        ok("dialmode-auto-grammar", AntiDpi.isValidDialMode(dmf.dialMode));
        dmf.dialMode = "Decoy222"; dmf.decoySni = "";
        ok("dialmode-bare-valid-default", AetherEditor.validate(dmf).isEmpty());
        AetherEditor.normalizeDialMode(dmf);
        ok("dialmode-bare-normalized",
                dmf.dialMode.equals("Decoy222.auto.chatgpt.com")
                && dmf.decoySni.equals("chatgpt.com"));
        dmf.dialMode = "Decoy222.strict.swap.64.example.com";
        ok("dialmode-full-valid", AetherEditor.validate(dmf).isEmpty());
        Profile hopSrc = AetherEditor.toProfile(dmf, null);
        String hopCfg = XrayConfig.buildSocksHop(1819,
                new XrayConfig.Options(), hopSrc);
        ok("dialmode-in-hop-config", hopCfg.contains(
                "\"dialMode\":\"Decoy222.strict.swap.64.example.com\""));


        // TCPing and real delay are separate fields, -1 = tested/no answer.
        Profile pingP = Profile.parse(
                "vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls#Synthetic");
        ok("ping-untested-default", pingP.pingMs == -2 && pingP.tcpPingMs == -2);
        pingP.tcpPingMs = -1; pingP.pingMs = 123;
        StoreData.Data pd = new StoreData.Data();
        pd.profiles.add(pingP);
        Profile pingBack = StoreData.decode(StoreData.encode(pd)).profiles.get(0);
        ok("ping-separate-roundtrip", pingBack.tcpPingMs == -1
                && pingBack.pingMs == 123);


        // False-connected guard: every real stage must be done.
        ok("connected-all-stages", Health.canClaimConnected(true, true, false, true));
        ok("connected-proxy-only", Health.canClaimConnected(true, false, true, true));
        ok("not-connected-no-probe", !Health.canClaimConnected(true, true, false, false));
        ok("not-connected-no-tun", !Health.canClaimConnected(true, false, false, true));
        ok("not-connected-no-engine", !Health.canClaimConnected(false, true, false, true));
        ok("engine-single-attempt", Health.maxRetriesFor(true, 3) == 0);
        ok("normal-retries-kept", Health.maxRetriesFor(false, 3) == 3);


        ok("widget-small", Health.widgetTier(120, 70) == 0);
        ok("widget-medium", Health.widgetTier(220, 120) == 1);
        ok("widget-large", Health.widgetTier(320, 200) == 2);
        ok("widget-narrow-tall", Health.widgetTier(150, 220) == 0);


        // JSON-imported profile (empty rawLink) survives store round-trip.
        Profile jp = new Profile();
        jp.protocol = "tuic"; jp.name = "Synthetic JSON";
        jp.address = "example.com"; jp.port = 443;
        jp.credential = "00000000-0000-4000-8000-000000000001";
        jp.params.put("password", "synthetic");
        jp.rawLink = ""; jp.refreshId();
        StoreData.Data jd = new StoreData.Data();
        jd.profiles.add(jp);
        Profile jpBack = StoreData.decode(StoreData.encode(jd)).profiles.get(0);
        ok("json-profile-persists", "tuic".equals(jpBack.protocol)
                && jpBack.port == 443
                && "synthetic".equals(jpBack.param("password")));
        ok("b64-roundtrip", "hello".equals(new String(
                B64.decode(B64.encode("hello".getBytes(
                        java.nio.charset.StandardCharsets.UTF_8))),
                java.nio.charset.StandardCharsets.UTF_8)));
        ok("b64-url", B64.encodeUrlNoPad(new byte[]{(byte) 0xfb, (byte) 0xff})
                .equals("-_8"));
        // Detour cycle must not crash import.
        String cycle = "{\"outbounds\":["
                + "{\"type\":\"vless\",\"tag\":\"a\",\"server\":\"example.com\","
                + "\"server_port\":443,\"uuid\":\"00000000-0000-4000-8000-000000000001\","
                + "\"detour\":\"b\"},"
                + "{\"type\":\"vless\",\"tag\":\"b\",\"server\":\"example.org\","
                + "\"server_port\":443,\"uuid\":\"00000000-0000-4000-8000-000000000002\","
                + "\"detour\":\"a\"},"
                + "{\"type\":\"trojan\",\"tag\":\"main\",\"server\":\"example.net\","
                + "\"server_port\":443,\"password\":\"synthetic\",\"detour\":\"a\"}]}";
        ok("detour-cycle-safe", Profile.parseJsonImport(cycle).size() >= 1);

        // PattNG reference subsections (v2.11): fingerprints, presets,
        // tactics mode, DNS-inside, targetStrategy, exit-node config.
        for (String fpv : new String[]{"chrome", "chrome120", "firefox",
                "semi-python", "go", "chrome-shuffle", "firefox-shuffle"}) {
            AetherEditor.Fields ff = new AetherEditor.Fields();
            ff.fingerprint = fpv;
            ok("fingerprint-" + fpv, AetherEditor.validate(ff).isEmpty()
                    && fpv.equals(AetherEditor.fromProfile(
                            AetherEditor.toProfile(ff, null)).fingerprint));
        }
        ok("fp-core-chrome120",
                "chrome".equals(AetherEditor.fingerprintCoreValue("chrome120")));
        ok("fp-core-semi-python",
                "unsafe".equals(AetherEditor.fingerprintCoreValue("semi-python")));
        ok("fp-core-none",
                "".equals(AetherEditor.fingerprintCoreValue("none")));
        for (String preset : AetherEditor.FINALMASK_PRESETS) {
            String json = AetherEditor.finalMaskPresetJson(preset);
            ok("finalmask-preset-" + preset,
                    preset.equals(AetherEditor.finalMaskPresetOf(json))
                    && (json.isEmpty()
                        || !XrayConfig.validatedFinalMask(json).isEmpty()));
        }
        for (String dmv : new String[]{"oob.0", "oob.0,0", "ttl.10"}) {
            AetherEditor.Fields df = new AetherEditor.Fields();
            df.dialMode = dmv;
            ok("dialmode-preset-" + dmv, AetherEditor.validate(df).isEmpty());
        }
        // Screenshot regression: preset Decoy222 + empty Decoy SNI
        // must save (default filled), never dialmode-incomplete.
        AetherEditor.Fields decoy = new AetherEditor.Fields();
        AetherEditor.applyDialModePreset(decoy, "Decoy222");
        ok("dialmode-preset-fills-decoy",
                decoy.decoySni.equals(AetherEditor.DEFAULT_DECOY_SNI)
                && decoy.dialMode.equals(AetherEditor.DEFAULT_DIALMODE)
                && AetherEditor.validate(decoy).isEmpty());
        AetherEditor.Fields decoyBack = AetherEditor.fromProfile(
                Profile.parse(AetherEditor.toProfile(decoy, null).toLink()));
        ok("dialmode-preset-roundtrip",
                decoyBack.dialMode.equals(AetherEditor.DEFAULT_DIALMODE)
                && decoyBack.decoySni.equals("chatgpt.com"));
        String decoyHop = XrayConfig.buildSocksHop(1820,
                new XrayConfig.Options(), AetherEditor.toProfile(decoy, null));
        ok("dialmode-preset-applied-hop", decoyHop.contains(
                "\"dialMode\":\"Decoy222.auto.chatgpt.com\""));
        // User-chosen decoy is kept, not overwritten by the default.
        AetherEditor.Fields decoyUser = new AetherEditor.Fields();
        decoyUser.decoySni = "www.google.com";
        AetherEditor.applyDialModePreset(decoyUser, "Decoy222");
        ok("dialmode-preset-keeps-user-decoy",
                decoyUser.dialMode.equals("Decoy222.auto.www.google.com")
                && decoyUser.decoySni.equals("www.google.com"));
        // Bare stored link also loads expanded with the default decoy.
        AetherEditor.Fields bareBack = AetherEditor.fromProfile(Profile.parse(
                "aether://162.159.198.2:443?protocol=masque&exit_dialmode=Decoy222#x"));
        ok("dialmode-bare-link-normalized",
                bareBack.dialMode.equals(AetherEditor.DEFAULT_DIALMODE)
                && bareBack.decoySni.equals("chatgpt.com")
                && AetherEditor.validate(bareBack).isEmpty());
        // Global bare Decoy222 builds the default grammar too.
        AntiDpi bareAnti = new AntiDpi();
        bareAnti.dialMode = "Decoy222";
        ok("dialmode-global-default",
                bareAnti.buildDialMode().equals(AetherEditor.DEFAULT_DIALMODE));
        // Every SNI preset: valid + save/load round-trip per field.
        for (String preset : AetherEditor.MASQUE_SNI_PRESETS) {
            AetherEditor.Fields sf = new AetherEditor.Fields();
            sf.sni = preset;
            ok("masque-sni-preset-" + preset,
                    AetherEditor.validate(sf).isEmpty()
                    && preset.equals(AetherEditor.fromProfile(Profile.parse(
                            AetherEditor.toProfile(sf, null).toLink())).sni));
        }
        for (String preset : AetherEditor.DECOY_SNI_PRESETS) {
            AetherEditor.Fields sf = new AetherEditor.Fields();
            sf.decoySni = preset;
            AetherEditor.applyDialModePreset(sf, "Decoy222");
            AetherEditor.Fields sb = AetherEditor.fromProfile(Profile.parse(
                    AetherEditor.toProfile(sf, null).toLink()));
            ok("decoy-sni-preset-" + preset,
                    AetherEditor.validate(sf).isEmpty()
                    && preset.equals(sb.decoySni)
                    && sb.dialMode.equals("Decoy222.auto." + preset));
        }
        for (String preset : AetherEditor.API_SNI_PRESETS) {
            AetherEditor.Fields sf = new AetherEditor.Fields();
            sf.apiSni = preset;
            ok("api-sni-preset-" + preset,
                    AetherEditor.validate(sf).isEmpty()
                    && preset.equals(AetherEditor.fromProfile(Profile.parse(
                            AetherEditor.toProfile(sf, null).toLink())).apiSni)
                    && AetherEditor.previewCommand(sf)
                            .contains("--api-sni " + preset));
        }
        for (String preset : AetherEditor.CDN_SNI_PRESETS) {
            AetherEditor.Fields sf = new AetherEditor.Fields();
            sf.psiphon = "chain"; sf.psiphonCdnSni = preset;
            ok("cdn-sni-preset-" + preset,
                    AetherEditor.validate(sf).isEmpty()
                    && preset.equals(AetherEditor.fromProfile(Profile.parse(
                            AetherEditor.toProfile(sf, null).toLink()))
                            .psiphonCdnSni));
        }
        for (String preset : AetherEditor.MANUAL_SNI_PRESETS) {
            String mlink = ManualProfile.buildLink("vless", "Synthetic",
                    "example.com", "443",
                    "00000000-0000-4000-8000-000000000001",
                    "security=tls&sni=" + preset);
            Profile mp = Profile.parse(mlink);
            ok("manual-sni-preset-" + preset,
                    mp != null && preset.equals(mp.param("sni")));
        }
        // ECH: off by default, only user opt-in turns it on.
        AetherEditor.Fields echDef = new AetherEditor.Fields();
        ok("ech-default-off", !echDef.ech
                && !AetherEditor.previewCommand(echDef).contains("--ech")
                && "off".equals(AetherEditor.toProfile(echDef, null)
                        .param("ech")));
        AetherEditor.Fields echMissing = AetherEditor.fromProfile(
                Profile.parse("aether://162.159.198.2:443?protocol=masque#x"));
        ok("ech-missing-off", !echMissing.ech);
        echDef.ech = true;
        AetherEditor.Fields echBack = AetherEditor.fromProfile(Profile.parse(
                AetherEditor.toProfile(echDef, null).toLink()));
        ok("ech-optin-roundtrip", echBack.ech
                && AetherEditor.previewCommand(echDef)
                        .contains("--ech auto"));
        echBack.ech = false;
        ok("ech-off-roundtrip", !AetherEditor.fromProfile(Profile.parse(
                AetherEditor.toProfile(echBack, null).toLink())).ech);
        // Manual SNI entry still works alongside presets.
        AetherEditor.Fields manualSni = new AetherEditor.Fields();
        manualSni.sni = "custom.example.org";
        manualSni.decoySni = "decoy.example.org";
        ok("sni-manual-entry", AetherEditor.validate(manualSni).isEmpty());
        AetherEditor.Fields other = new AetherEditor.Fields();
        other.psiphonTacticsMode = "off";
        other.dnsInside = false;
        other.targetStrategy = "ForceIPv4v6";
        other.exitNode = "synthetic-exit-id";
        AetherEditor.Fields otherBack = AetherEditor.fromProfile(
                AetherEditor.toProfile(other, null));
        ok("other-settings-roundtrip", AetherEditor.validate(other).isEmpty()
                && "off".equals(otherBack.psiphonTacticsMode)
                && !otherBack.dnsInside
                && "ForceIPv4v6".equals(otherBack.targetStrategy)
                && "synthetic-exit-id".equals(otherBack.exitNode));
        ok("api-defaults", AetherEditor.API_HOST_DEFAULT
                        .equals("api.devices.cloudflare.com")
                && AetherEditor.API_HOST_FALLBACK
                        .equals("api.cloudflareclient.com"));
        ok("opener-automatic-first",
                "auto".equals(AetherEditor.OPENERS[0]));

                // Protocol field matrix (PattNG pattern).
        ok("matrix-wg", !AetherEditor.visibleGroups("wg", "h3", "off", false)
                .contains("transport")
                && AetherEditor.visibleGroups("wg", "h3", "off", false)
                .contains("addressPort"));
        ok("matrix-masque-h3", AetherEditor.visibleGroups("masque", "h3",
                "off", false).contains("opener")
                && !AetherEditor.visibleGroups("masque", "h3", "off", false)
                .contains("fragment"));
        ok("matrix-masque-h2", AetherEditor.visibleGroups("masque", "h2",
                "off", false).contains("fragment")
                && !AetherEditor.visibleGroups("masque", "h2", "off", false)
                .contains("handshake"));
        ok("matrix-mim-hops", AetherEditor.visibleGroups("mim", "h3",
                "off", true).contains("hops")
                && AetherEditor.visibleGroups("mim", "h3", "off", true)
                .contains("psiphonDetails"));
        ok("matrix-wiw", AetherEditor.visibleGroups("gool-classic", "h3",
                "off", false).contains("hops")
                && !AetherEditor.visibleGroups("gool-classic", "h3", "off",
                false).contains("masqueSni"));
        // Irrelevant MASQUE fields never written for WireGuard.
        AetherEditor.Fields wg = new AetherEditor.Fields();
        wg.protocol = "wg"; wg.sni = "chatgpt.com"; wg.ech = true;
        Profile wgp = AetherEditor.toProfile(wg, null);
        ok("wg-irrelevant-not-saved", wgp.param("masque_sni").isEmpty()
                && wgp.param("ech").isEmpty()
                && wgp.param("transport").isEmpty());
        ok("wg-args-clean", !AetherEditor.previewCommand(wg)
                .contains("--masque-sni")
                && !AetherEditor.previewCommand(wg).contains("--h3"));
        // Two-hop outer/inner round-trip + engine flags per protocol.
        for (String[] hopCase : new String[][]{
                {"gool-classic", "--wiw-outer", "--wiw-inner"},
                {"mim", "--mim-outer", "--mim-inner"},
                {"gool", "--peer", "--gool-peer"}}) {
            AetherEditor.Fields hf = new AetherEditor.Fields();
            hf.protocol = hopCase[0];
            hf.outerHop = "1.2.3.4:2408"; hf.innerHop = "5.6.7.8:2408";
            ok("hops-" + hopCase[0] + "-valid",
                    AetherEditor.validate(hf).isEmpty());
            String hcmd = AetherEditor.previewCommand(hf);
            ok("hops-" + hopCase[0] + "-cmd",
                    hcmd.contains(hopCase[1] + " 1.2.3.4:2408")
                    && hcmd.contains(hopCase[2] + " 5.6.7.8:2408"));
            AetherEditor.Fields hg2 = AetherEditor.fromProfile(
                    Profile.parse(AetherEditor.toProfile(hf, null).toLink()));
            ok("hops-" + hopCase[0] + "-roundtrip",
                    "1.2.3.4:2408".equals(hg2.outerHop)
                    && "5.6.7.8:2408".equals(hg2.innerHop));
        }
                // NAT64: gool only, presets + manual + empty default.
        for (String spec : new String[]{"", "off", "NL", "GB", "FI",
                "US", "NL,GB", "2a00:1098:2b::1:0:0/96"}) {
            AetherEditor.Fields nf = new AetherEditor.Fields();
            nf.protocol = "gool"; nf.nat64 = spec;
            ok("nat64-valid-" + spec, AetherEditor.validate(nf).isEmpty());
            String ncmd = AetherEditor.previewCommand(nf);
            ok("nat64-cmd-" + spec, spec.isEmpty()
                    ? !ncmd.contains("--nat64")
                    : ncmd.contains("--nat64 " + spec));
            AetherEditor.Fields ng = AetherEditor.fromProfile(
                    Profile.parse(AetherEditor.toProfile(nf, null).toLink()));
            ok("nat64-roundtrip-" + spec, spec.equals(ng.nat64));
        }
        AetherEditor.Fields badNat = new AetherEditor.Fields();
        badNat.protocol = "gool"; badNat.nat64 = "XYZ!";
        ok("nat64-invalid", AetherEditor.validate(badNat).contains("nat64"));
        AetherEditor.Fields wgNat = new AetherEditor.Fields();
        wgNat.protocol = "wg"; wgNat.nat64 = "NL";
        ok("nat64-hidden-wg", !AetherEditor.visibleGroups("wg", "h3",
                "off", false).contains("nat64")
                && AetherEditor.toProfile(wgNat, null).param("nat64").isEmpty()
                && !AetherEditor.previewCommand(wgNat).contains("--nat64"));
        System.out.println("AetherEditorTest: " + pass + " passed, " + fail + " failed");
        if (fail > 0) System.exit(1);
    }
}
