package com.ali.icyng

/** Display/connect slice: proxy-only consent, Aether
 *  defaults + wg-over-masque, fresh-install defaults,
 *  card type line / Aether route, routing editor model,
 *  per-app menu helpers, log filter, manual reorder,
 *  sort-by-test persisted order, WG/HY2 editor fields,
 *  v2rayng install deeplink validation. Pure logic only. */
open class DisplayConnectTest {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(name: String?, cond: Boolean) {
            if (cond) {
                passed++
                (System.out)!!.println(("PASS " + name))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + name))
            }
        }
        @JvmStatic fun main(args: Array<String?>?) {
            // 1 proxy-only: no VPN consent
            check("proxy-only no consent",
                !Health.vpnConsentRequired(true))
            check("vpn mode consent",
                Health.vpnConsentRequired(false))

            // 4 Aether new-profile defaults
            var f: AetherEditor.Fields? = AetherEditor.Fields()
            check("aether default wg",
                (f)!!.protocol.equals("wg"))
            check("aether default balanced",
                (f)!!.scan.equals("balanced"))
            check("aether default v4",
                (f)!!.ipVersion.equals("v4"))
            // vc32900 gool PattNG meaning: selector internal
            // "gool" is WG-over-MASQUE, labelled wg-over-masque.
            check("wg-over-masque in selector",
                (AetherEditor.PROTOCOLS)!!.contains("gool") &&
                AetherEditor.protocolToLink("gool")
                    .equals("wg-over-masque"))
            var wf: AetherEditor.Fields? = AetherEditor.Fields()
            (wf)!!.protocol = "gool"
            check("wg-over-masque validates",
                !((AetherEditor.validate(wf))!!
                    .contains("protocol")))
            check("wg-over-masque engine normalizes gool",
                AetherEngine.normalizeProtocol("wg-over-masque")
                    .equals("gool"))
            // stored profile values untouched by defaults
            var stored: Profile? = Profile.parse(
                "aether://?protocol=masque&scan=turbo&ip=both#old")
            var sf: AetherEditor.Fields? =
                AetherEditor.fromProfile(stored)
            check("stored aether kept",
                (sf)!!.protocol.equals("masque")
                    && (sf)!!.scan.equals("turbo")
                    && (sf)!!.ipVersion.equals("both"))

            // 5 fresh defaults off (options default)
            check("sniffing routeOnly default off",
                !XrayConfig.Options().sniffingRouteOnly)

            // 3/6 type line + Aether route
            var chain: Profile? = Profile.parse(
                "aether://?protocol=wg&psiphon=chain#ae")
            check("aether chain route",
                (chain)!!.aetherRoute()
                    .equals("Aether WireGuard \u2192 Psiphon"))
            var rev: Profile? = Profile.parse(
                "aether://?protocol=masque&psiphon=reverse#ae")
            check("aether reverse route",
                (rev)!!.aetherRoute()
                    .equals("Psiphon \u2192 Aether MASQUE"))
            var only: Profile? = Profile.parse(
                "aether://?protocol=wg&psiphon=only#ae")
            check("aether only route",
                (only)!!.aetherRoute().equals("Psiphon only"))
            var vl: Profile? = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555" + "@example.com:443?type=ws&security=tls" + "&allowInsecure=1#vl")
            check("type line network/security/insecure",
                (vl)!!.typeLine().contains("WS")
                    && (vl)!!.typeLine().contains("TLS")
                    && (vl)!!.typeLine()
                        .contains("tls insecure"))
            var pg: Profile? = Profile()
            (pg)!!.protocol = "policygroup"
            ((pg)!!.params)!!.put("policyGroupType", "leastLoad")
            ((pg)!!.params)!!.put("policyGroupFilter", "DE")
            check("policygroup type line",
                (pg)!!.typeLine().contains("leastLoad")
                    && (pg)!!.typeLine().contains("filter: DE"))

            // 7 routing editor model
            var r: Routing.Rule? = Routing.Rule("r1", "direct")
            (r)!!.id = "id1"
            ((r)!!.domains)!!.add("domain:example.com")
            ((r)!!.processes)!!.add("com.example.app")
            ((r)!!.protocols)!!.add("tls")
            (r)!!.ports = "443"
            (r)!!.network = "tcp"
            check("rule summary full",
                Routing.ruleSummary(r).contains("process:")
                    && Routing.ruleSummary(r)
                        .contains("protocol: tls")
                    && Routing.ruleSummary(r)
                        .contains("\u2192 direct"))
            check("outboundTagOf",
                Routing.outboundTagOf(r).equals("direct"))
            check("parseRuleList",
                Routing.parseRuleList("a.com, b.com\nc.com")
                    .size == 3)
            var r2: Routing.Rule? = Routing.Rule("r2", "proxy")
            (r2)!!.id = "id2"
            ((r2)!!.domains)!!.add("domain:other.com")
            var rules: MutableList<Routing.Rule?>? =
                arrayListOf(r, r2)
            check("moveRule down",
                Routing.moveRule(rules, "id1", 1)
                    && (rules)!!.get(0)!!.id.equals("id2"))
            (r2)!!.locked = true
            check("locked rule not crossed",
                !Routing.moveRule(rules, "id1", -1))
            check("locked rule not moved",
                !Routing.moveRule(rules, "id2", 1))
            check("locked summary lock",
                Routing.ruleSummary(r2).startsWith(
                    "\uD83D\uDD12"))

            // 9 per-app helpers
            check("parsePackageList",
                Routing.parsePackageList(
                    "com.a.app\ncom.b.app, bad")
                    .size == 2)
            check("invertPackages",
                Routing.invertPackages(
                    arrayListOf("com.a.app", "com.b.app"),
                    arrayListOf("com.a.app"))
                    .equals(arrayListOf("com.b.app")))
            check("proxy app heuristic",
                Routing.isProxyAppName("org.torproject.torbrowser",
                    "Tor Browser")
                    && !Routing.isProxyAppName(
                        "com.example.notes", "Notes"))
            check("exportPackageList",
                Routing.exportPackageList(
                    arrayListOf("com.a.app", "com.a.app"))
                    .equals("com.a.app"))

            // 11 log filter
            check("filterLog",
                Health.filterLog("alpha\nBeta\ngamma", "bet")
                    .equals("Beta"))
            check("filterLog blank",
                Health.filterLog("a\nb", "").equals("a\nb"))
            check("filterLog none",
                Health.filterLog("a", "zzz").equals("\u2014"))

            // 12 manual reorder + sort by test
            var p1: Profile? = Profile()
            (p1)!!.id = "p1"; (p1)!!.pingMs = 300
            (p1)!!.lastPingKind = "real"
            var p2: Profile? = Profile()
            (p2)!!.id = "p2"; (p2)!!.pingMs = 100
            (p2)!!.lastPingKind = "real"
            var p3: Profile? = Profile()
            (p3)!!.id = "p3"
            var plist: MutableList<Profile?>? =
                arrayListOf(p1, p2, p3)
            check("moveProfile",
                Organize.moveProfile(plist, "p3", -1)
                    && (plist)!!.get(1)!!.id.equals("p3"))
            check("moveProfile end",
                !Organize.moveProfile(plist, "p1", -1))
            var ordered: MutableList<Profile?> =
                Organize.sortByTestOrder(
                    arrayListOf(p1, p3, p2))
            check("sortByTestOrder",
                ordered.get(0)!!.id.equals("p2")
                    && ordered.get(1)!!.id.equals("p1")
                    && ordered.get(2)!!.id.equals("p3"))

            // 13 WG/HY2 editor fields round-trip
            var wgKey: String =
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            var mf: ManualProfile.Fields? =
                ManualProfile.Fields()
            (mf)!!.protocol = "wireguard"
            (mf)!!.name = "wg1"
            (mf)!!.address = "example.com"
            (mf)!!.port = "51820"
            (mf)!!.privateKey = wgKey
            (mf)!!.publicKey = wgKey
            (mf)!!.localAddress = "10.0.0.2/32, fd00::2/128"
            (mf)!!.mtu = "1280"
            (mf)!!.presharedKey = wgKey
            (mf)!!.reserved = "0,0,0"
            (mf)!!.remoteDns = "1.1.1.1"
            check("wg fields validate",
                (ManualProfile.validate(mf))!!.isEmpty())
            var wgLink: String? = ManualProfile.build(mf)
            var wgParsed: Profile? = Profile.parse(wgLink)
            check("wg fields in link",
                wgParsed != null
                    && (wgParsed)!!.param("presharedKey")
                        .equals(wgKey)
                    && (wgParsed)!!.param("reserved")
                        .equals("0,0,0"))
            var wgBack: ManualProfile.Fields? =
                ManualProfile.fromProfile(wgParsed)
            check("wg fields roundtrip",
                (wgBack)!!.presharedKey.equals(wgKey)
                    && (wgBack)!!.remoteDns.equals("1.1.1.1"))
            (mf)!!.reserved = "1,2"
            check("wg reserved invalid",
                (ManualProfile.validate(mf))!!
                    .contains("reserved"))
            var hf: ManualProfile.Fields? =
                ManualProfile.Fields()
            (hf)!!.protocol = "hysteria2"
            (hf)!!.name = "hy1"
            (hf)!!.address = "example.com"
            (hf)!!.port = "443"
            (hf)!!.password = "secret"
            (hf)!!.hy2Up = "100"
            (hf)!!.hy2Down = "200"
            (hf)!!.hy2Mport = "20000-30000"
            (hf)!!.hy2HopInterval = "30"
            (hf)!!.hy2MinPacket = "512"
            (hf)!!.hy2MaxPacket = "1200"
            check("hy2 fields validate",
                (ManualProfile.validate(hf))!!.isEmpty())
            var hyLink: String? = ManualProfile.build(hf)
            var hyParsed: Profile? = Profile.parse(hyLink)
            var hyBack: ManualProfile.Fields? =
                ManualProfile.fromProfile(hyParsed)
            check("hy2 fields roundtrip",
                (hyBack)!!.hy2Up.equals("100")
                    && (hyBack)!!.hy2Mport
                        .equals("20000-30000")
                    && (hyBack)!!.hy2MinPacket.equals("512"))
            (hf)!!.hy2Up = "fast"
            check("hy2 rate invalid",
                (ManualProfile.validate(hf))!!
                    .contains("hy2Up"))

            // (c) v2rayng install deeplink
            check("v2rayng install-sub valid",
                InstallLinkLogic.validate("v2rayng",
                    "install-sub", "https://example.com/sub")
                    .equals("https://example.com/sub"))
            check("v2rayng install-config valid",
                InstallLinkLogic.validate("v2rayng",
                    "install-config", "https://example.com/c")
                    .equals("https://example.com/c"))
            check("v2rayng http rejected",
                InstallLinkLogic.validate("v2rayng",
                    "install-sub", "http://example.com/sub")
                    == null)
            check("icyng install still valid",
                InstallLinkLogic.validate("icyng", "install",
                    "https://example.com/sub")
                    .equals("https://example.com/sub"))
            check("unknown host rejected",
                InstallLinkLogic.validate("v2rayng", "other",
                    "https://example.com/sub") == null)

            (System.out)!!.println(
                "DisplayConnectTest: " + passed + " passed, " + failed + " failed")
            if (failed > 0) {
                throw AssertionError(
                    "DisplayConnectTest failures: " + failed)
            }
        }
    }
}
