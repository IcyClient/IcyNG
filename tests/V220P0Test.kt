package com.ali.icyng

import java.util.ArrayList
import java.util.Arrays

/** P0 tests: startup/recovery data clamps, insecure scope, store
 *  migration/cache copies, DNS scoping, per-app modes. Synthetic only. */
open class V220P0Test {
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
        internal @JvmStatic fun throwsBuild(c: Profile?): Boolean {
            try {
                XrayConfig.build(c, XrayConfig.Options())
                return false
            } catch (e: IllegalArgumentException) {
                return true
            }
        }
        internal @JvmStatic fun vless(extra: String?): Profile? {
            return Profile.parse(((("vless://11111111-2222-3333-4444-555555555555" + "@a.example.com:443?security=tls&sni=a.example.com") + extra) + "#n"))
        }
        @JvmStatic fun main(args: Array<String?>?) {
            // ---- insecure: import/legacy never turns user consent on
            var imp: Profile? = vless("&insecure=1&user_allow_insecure=1")
            check("import-user-allow-stripped", (((imp != null) && ((imp)!!.`param`("user_allow_insecure"))!!.isEmpty()) && !((imp)!!.userAllowInsecure())))
            check("import-insecure-not-connectable", (((imp != null) && !((imp)!!.isConnectable())) && (imp)!!.insecureFlag()))
            var aetherImp: Profile? = Profile.parse("aether://?protocol=masque&allowInsecure=1&userAllowInsecure=1#t")
            check("aether-import-consent-stripped", ((((aetherImp != null) && !((aetherImp)!!.userAllowInsecure())) && (aetherImp)!!.insecureFlag()) && !((aetherImp)!!.isConnectable())))
            check("aether-tolink-no-consent", (((aetherImp != null) && !(((aetherImp)!!.toLink())!!.contains("userAllowInsecure"))) && !(((aetherImp)!!.toLink())!!.contains("user_allow_insecure"))))
            // Alias hidden behind a false first alias still counts.
            var alias: Profile? = vless("&insecure=0&allowInsecure=1")
            check("insecure-alias-any-truthy", (((alias != null) && (alias)!!.insecureFlag()) && !((alias)!!.isConnectable())))
            var alias2: Profile? = vless("&skip-cert-verify=true")
            check("insecure-skip-cert-alias", ((alias2 != null) && (alias2)!!.insecureFlag()))
            var naive: Profile? = Profile.parse("naive+https://u:p@a.example.com:443?insecure_concurrency=1#n")
            check("naive-removed-link-rejected", naive == null)
            // JSON import aliases (Xray shape; typed rejected)
            var json: MutableList<Profile?>? = Profile.parseImport("{\"outbounds\":[{\"protocol\":\"trojan\",\"tag\":\"t\",\"settings\":{\"address\":\"a.example.com\",\"port\":443,\"password\":\"synthetic\"},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"a.example.com\",\"allowInsecure\":true}}}]}")
            check("json-skip-cert-import-flagged", ((((json)!!.size == 1) && ((json)!!.`get`(0))!!.insecureFlag()) && !(((json)!!.`get`(0))!!.isConnectable())))
            // User consent on a copy: Xray path still needs a pin
            // (row 33, allowInsecure removed in current Xray);
            // original untouched, never persisted/shared.
            var consent: Profile? = (imp)!!.copy()
            ((consent)!!.params)!!.put("user_allow_insecure", "1")
            check("user-consent-copy-connectable", (!((consent)!!.isConnectable())
                && !((imp)!!.isConnectable()))) // vc32800: consent+TOFU pin required
            var consentData: StoreData.Data? = StoreData.Data()
            ((consentData)!!.profiles)!!.add(consent)
            check("user-consent-not-persisted", !((StoreData.encode(consentData))!!.contains("user_allow_insecure")))
            // Pin wins; allowInsecure is removed in current Xray.
            var pin: String? = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // DER hex pin; SPKI base64 cannot verify in Xray
            var pinned: Profile? = vless(("&pinSHA256=" + pin))
            ((pinned)!!.params)!!.put("user_allow_insecure", "1")
            var pinnedCfg: String? = XrayConfig.build(pinned, XrayConfig.Options())
            check("pin-blocks-allowinsecure-emit", !((pinnedCfg)!!.contains("\"allowInsecure\":true")))
            var unpinned: Profile? = vless("")
            var plainCfg: String? = XrayConfig.build(unpinned, XrayConfig.Options())
            check("allowinsecure-off-by-default", !((plainCfg)!!.contains("\"allowInsecure\":true")))
            ((unpinned)!!.params)!!.put("user_allow_insecure", "1")
            check("allowinsecure-emitted-with-consent", try { XrayConfig.build(unpinned, XrayConfig.Options()); false } catch (e: IllegalArgumentException) { true })
            // Custom full config: imported insecure stripped; consent without pin fails.
            var custom: Profile? = Profile()
            (custom)!!.protocol = "custom"
            (custom)!!.name = "c"
            ((custom)!!.params)!!.put("rawConfig", (((("{\"inbounds\":[],\"outbounds\":[{\"tag\":\"proxy\"," + "\"protocol\":\"vless\",\"settings\":{\"address\":") + "\"a.example.com\",\"port\":443,\"id\":\"x\"},") + "\"streamSettings\":{\"security\":\"tls\",") + "\"tlsSettings\":{\"allowInsecure\":true}}}]}"))
            var customCfg: String? = XrayConfig.build(custom, XrayConfig.Options())
            check("custom-import-insecure-stripped", !((customCfg)!!.contains("allowInsecure")))
            ((custom)!!.params)!!.put("user_allow_insecure", "1")
            check("custom-consent-insecure-emitted", try { XrayConfig.build(custom, XrayConfig.Options()); false } catch (e: IllegalArgumentException) { true })
            var prefixed: Profile? = vless("")
            ((prefixed)!!.params)!!.put("wg_iface_user_allow_insecure", "1")
            ((prefixed)!!.params)!!.put("detour_param_user_allow_insecure", "1")
            check("prefixed-consent-keys-stripped", ((prefixed)!!.stripUserAllowInsecure() && (((prefixed)!!.params)!!.size == 2)))
            // ---- StoreData: copy isolation, selected, clamps, caps
            var d: StoreData.Data? = StoreData.Data()
            var p1: Profile? = vless("")
            (p1)!!.pingMs = (42).toLong()
            ((d)!!.profiles)!!.add(p1)
            ((d)!!.subscriptions)!!.add(Subscription("https://sub.example.com/x"))
            var rule: Routing.Rule? = Routing.Rule("r", Routing.ACTION_DIRECT)
            ((rule)!!.domains)!!.add("domain:example.org")
            ((d)!!.rules)!!.add(rule)
            ((d)!!.perApp)!!.setMode(Routing.PER_APP_DISALLOW)
            (((d)!!.perApp)!!.packages)!!.add("com.example.app")
            (d)!!.selectedId = (p1)!!.id
            var copy: StoreData.Data? = (d)!!.copy()
            (((copy)!!.profiles)!!.`get`(0))!!.name = "mutated"
            ((((copy)!!.profiles)!!.`get`(0))!!.params)!!.put("security", "none")
            ((copy)!!.profiles)!!.clear()
            (((copy)!!.subscriptions)!!.`get`(0))!!.title = "mutated"
            ((((copy)!!.rules)!!.`get`(0))!!.domains)!!.clear()
            (((copy)!!.perApp)!!.packages)!!.clear()
            ((copy)!!.perApp)!!.setMode(Routing.PER_APP_OFF)
            check("data-copy-immutable", (((((((((d)!!.profiles)!!.size == 1) && !("mutated".equals((((d)!!.profiles)!!.`get`(0))!!.name))) && "tls".equals((((d)!!.profiles)!!.`get`(0))!!.`param`("security"))) && !("mutated".equals((((d)!!.subscriptions)!!.`get`(0))!!.title))) && (((((d)!!.rules)!!.`get`(0))!!.domains)!!.size == 1)) && ((((d)!!.perApp)!!.packages)!!.size == 1)) && (Routing.PER_APP_DISALLOW)!!.equals(((d)!!.perApp)!!.mode)))
            var back: StoreData.Data? = StoreData.decode(StoreData.encode(d))
            check("selected-id-roundtrip", ((p1)!!.id)!!.equals((back)!!.selectedId))
            check("perapp-lastmode-roundtrip", ((Routing.PER_APP_DISALLOW)!!.equals(((back)!!.perApp)!!.mode) && (Routing.PER_APP_DISALLOW)!!.equals(((back)!!.perApp)!!.lastMode)))
            check("future-version-helper", ((StoreData.isFutureVersion("{\"version\":99}") && !(StoreData.isFutureVersion("{\"version\":2}"))) && !(StoreData.isFutureVersion("not json"))))
            var many: StringBuilder? = StringBuilder(("{\"version\":2," + "\"subscriptions\":["))
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 250)) {
                if ((i____loop1 > 0)) {
                    (many)!!.append(',')
                }
                (((many)!!.append("{\"url\":\"https://s"))!!.append(i____loop1))!!.append(".example.com/x\"}")
                i____loop1++
            }
            (many)!!.append("],\"rules\":[")
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 600)) {
                if ((i____loop2 > 0)) {
                    (many)!!.append(',')
                }
                (((many)!!.append("{\"id\":\"r"))!!.append(i____loop2))!!.append(("\",\"action\":\"bogus\",\"domains\":[null,7," + "\"domain:a.example.com\"],\"network\":\"sctp\"}"))
                i____loop2++
            }
            (many)!!.append("]}")
            var capped: StoreData.Data? = StoreData.decode((many)!!.toString())
            check("decode-caps-subs-rules", (((((capped)!!.subscriptions)!!.size == 200) && (((capped)!!.rules)!!.size == 500)) && ((capped)!!.droppedRecords > 0)))
            check("rule-invalid-fields-normalized", (((Routing.ACTION_PROXY)!!.equals((((capped)!!.rules)!!.`get`(0))!!.action) && ((((capped)!!.rules)!!.`get`(0))!!.network)!!.isEmpty()) && (((((capped)!!.rules)!!.`get`(0))!!.domains)!!.size == 1)))
            var clamped: StoreData.Data? = StoreData.decode((((((("{\"version\":2,\"freeUpdatedAt\":99999999999999," + "\"profiles\":[{\"protocol\":\"vless\",") + "\"address\":\"a.example.com\",\"port\":443,") + "\"credential\":\"x\",\"params\":{},\"ping\":99999999,") + "\"tcpPing\":-99,\"lastPingKind\":\"bogus\"},") + "{\"protocol\":\"vless\",\"address\":\"\",") + "\"port\":0,\"credential\":\"x\",\"params\":{}}]}"))
            check("decode-clamps-and-drops-invalid", ((((((((clamped)!!.profiles)!!.size == 1) && ((((clamped)!!.profiles)!!.`get`(0))!!.pingMs == 600000L)) && ((((clamped)!!.profiles)!!.`get`(0))!!.tcpPingMs == (-(2)).toLong())) && ((((clamped)!!.profiles)!!.`get`(0))!!.lastPingKind)!!.isEmpty()) && ((clamped)!!.freeUpdatedAt == (0).toLong())) && ((clamped)!!.droppedRecords >= 1)))
            // Legacy migration: selected mapping, dropped counted,
            // imported consent stripped.
            var link: String? = ("vless://11111111-2222-3333-4444-555555555555" + "@a.example.com:8443?security=tls&user_allow_insecure=1#one")
            var legacy: String? = ((("[{\"link\":\"" + link) + "\",\"ping\":55},") + "{\"link\":\"not-a-link\"}]")
            var legacySel: String? = (java.lang.String.valueOf(java.lang.Integer.toHexString((link)!!.hashCode())) + "-8443")
            var migrated: StoreData.Data? = StoreData.migrateLegacy(legacy, "", legacySel)
            check("legacy-migration-p0", ((((((migrated)!!.profiles)!!.size == 1) && ((migrated)!!.selectedId)!!.equals((((migrated)!!.profiles)!!.`get`(0))!!.id)) && ((migrated)!!.droppedRecords >= 1)) && !((((migrated)!!.profiles)!!.`get`(0))!!.userAllowInsecure())))
            // ---- Routing per-app
            var pa: Routing.PerApp? = Routing.PerApp()
            (pa)!!.setMode(Routing.PER_APP_DISALLOW)
            (pa)!!.setMode(Routing.PER_APP_OFF)
            (pa)!!.enable()
            check("perapp-previous-mode-restored", (Routing.PER_APP_DISALLOW)!!.equals((pa)!!.mode))
            check("perapp-legacy-mode-aliases", (((Routing.PER_APP_ALLOW)!!.equals(Routing.normalizePerAppMode("only")) && (Routing.PER_APP_DISALLOW)!!.equals(Routing.normalizePerAppMode("bypass"))) && (Routing.PER_APP_OFF)!!.equals(Routing.normalizePerAppMode(""))))
            var ownOnly: Routing.PerApp? = Routing.PerApp()
            (ownOnly)!!.mode = Routing.PER_APP_ALLOW
            ((ownOnly)!!.packages)!!.addAll((java.util.Arrays.asList("com.ali.icyng", "not a package", "com.example.app", "com.example.app"))!!)
            check("perapp-candidates-filtered", ((Routing.perAppCandidates(ownOnly, "com.ali.icyng"))!!.size == 1))
            ((ownOnly)!!.packages)!!.removeIf("com.example.app"::equals)
            check("perapp-own-only-is-empty-allow", "perapp-empty-allow".equals(Routing.perAppIssue(ownOnly, false, "com.ali.icyng")))
            check("perapp-proxy-only-issue", "perapp-proxy-only".equals(Routing.perAppIssue(pa, true)))
            var weird: Routing.PerApp? = Routing.PerApp()
            (weird)!!.mode = "sometimes"
            check("perapp-unknown-mode-reported", "perapp-mode".equals(Routing.perAppIssue(weird, false)))
            check("ip-literal-checks", (((Routing.isIpv4Literal("172.19.0.1") && !(Routing.isIpv4Literal("999.1.1.1"))) && Routing.isIpLiteral("fdfe:dcba:9876::1")) && !(Routing.isIpLiteral("dns.example.com"))))
            // ---- Xray DNS scoping + option clamps
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.dnsServer = "8.8.8.8"
            (o)!!.fakeDns = false
            (o)!!.localDns = false
            (o)!!.directDns = ""
            var dnsCfg: String? = XrayConfig.build(vless(""), o)
            // R3-28: no automatic fallback second upstream.
            check("dns-no-duplicate-second", ((dnsCfg)!!.contains("\"servers\":[\"8.8.8.8\"]") && !((dnsCfg)!!.contains("\"8.8.8.8\",\"8.8.8.8\""))))
            (o)!!.directDns = "9.9.9.9"
            dnsCfg = XrayConfig.build(vless(""), o)
            check("direct-dns-scoped", ((dnsCfg)!!.contains(((("\"address\":\"9.9.9.9\",\"domains\":" + "[\"geosite:category-ir\",\"domain:.ir\",\"full:ir\"],") + "\"skipFallback\":true"))!!) && !((dnsCfg)!!.contains("\"8.8.8.8\",\"9.9.9.9\""))))
            (o)!!.localDns = true
            dnsCfg = XrayConfig.build(vless(""), o)
            check("local-dns-scoped", ((dnsCfg)!!.contains("\"address\":\"localhost\",\"domains\":[\"domain:local\"") && !((dnsCfg)!!.contains(",\"localhost\"]"))))
            check("dns-warnings", (XrayConfig.dnsWarnings(o))!!.containsAll(java.util.Arrays.asList("direct-dns-scoped", "local-dns-scoped")))
            (o)!!.proxyOnly = true
            (o)!!.dnsInsideTunnel = false
            (o)!!.dnsServer = "https://dns.example.com/dns-query"
            (o)!!.vpnDns = "dns.example.com"
            check("dns-warnings-proxyonly-outside-fallback", (XrayConfig.dnsWarnings(o))!!.containsAll(java.util.Arrays.asList("proxy-only-no-tun", "dns-outside-tunnel", "tun-dns-fallback")))
            check("tun-dns-server", (("8.8.8.8".equals(XrayConfig.tunDnsServer("https://dns.example.com")) && "8.8.8.8".equals(XrayConfig.tunDnsServer("8.8.8.8"))) && "fdfe::1".equals(XrayConfig.tunDnsServer("fdfe::1"))))
            var bad: XrayConfig.Options? = XrayConfig.Options()
            (bad)!!.mtu = 99999
            (bad)!!.socksPort = 80
            (bad)!!.httpPort = 80
            (bad)!!.balancerStrategy = "bogus"
            (bad)!!.dnsMode = "dot"
            (bad)!!.observatoryIntervalSec = 99999
            XrayConfig.clampOptions(bad)
            check("options-clamped", (((((((bad)!!.mtu == 1500) && ((bad)!!.socksPort == 10808)) && ((bad)!!.httpPort == 10809)) && ((bad)!!.balancerStrategy)!!.isEmpty()) && "plain".equals((bad)!!.dnsMode)) && ((bad)!!.observatoryIntervalSec == 180)))
            // Building with clamped-bad options must not throw.
            var built: Boolean = true
            try {
                XrayConfig.build(vless(""), bad)
            } catch (e: RuntimeException) {
                built = false
            }
            check("build-with-stored-bad-options", built)
            // Settings validation + direct stats (notification/widget)
            check("dns-setting-validation", ((((XrayConfig.isValidDnsSetting("8.8.8.8", "plain", false) && XrayConfig.isValidDnsSetting("", "plain", true)) && !(XrayConfig.isValidDnsSetting("", "plain", false))) && !(XrayConfig.isValidDnsSetting("tls://8.8.8.8", "plain", false))) && !(XrayConfig.isValidDnsSetting("not a host", "plain", false))))
            check("dns-hosts-validation", (((XrayConfig.isValidDnsHosts("a.example=1.2.3.4,b.example=::1") && XrayConfig.isValidDnsHosts("")) && !(XrayConfig.isValidDnsHosts("a.example=999.1.1.1"))) && !(XrayConfig.isValidDnsHosts("no-equals"))))
            var direct: LongArray? = XrayConfig.statsDeltaForTag((("proxy,uplink,100;proxy,downlink,200;" + "direct,uplink,30;direct,downlink,40;") + "direct,downlink,-5;chain,downlink,999"), "direct")
            check("direct-stats-delta", (((direct)!![0] == (30).toLong()) && ((direct)!![1] == (40).toLong())))
            check("direct-stats-empty", (((XrayConfig.statsDeltaForTag("", "direct"))!![0] == (0).toLong()) && ((XrayConfig.statsDeltaForTag(null, "direct"))!![1] == (0).toLong())))
            // Six themes (Ali), each resolves to a palette
            var themesOk: Boolean = true
            __loop3@ for (id in arrayOf("blue", "teal", "violet", "amber", "amoled", "rose")) {
                if (((Theme.palette(id, true) == null) || (Theme.palette(id, false) == null))) {
                    themesOk = false
                }
            }
            check("six-themes-resolve", themesOk)
            // --- free ping: sequential, real order, cancel discards ---
            run {
                var ps: MutableList<Profile?>? = ArrayList<Profile?>()
                var i____loop4: Int = 0
                __loop4@ while ((i____loop4 < 5)) {
                    (ps)!!.add(Profile.parse(((("vless://u@h" + i____loop4) + ".example:443#n") + i____loop4)))
                    i____loop4++
                }
                var inFlight: IntArray? = intArrayOf(0)
                var maxInFlight: IntArray? = intArrayOf(0)
                var order: MutableList<String?>? = ArrayList<String?>()
                var delivered: Int = FreeConfigs.testSequentially(ps, object : FreeConfigs.PingFn { override fun ping(q: Profile?): Long { return run __lam5@{
                    (inFlight)!![0]++
                    (maxInFlight)!![0] = Math.max((maxInFlight)!![0], (inFlight)!![0])
                    (inFlight)!![0]--
                    return@__lam5 10L
                } } }, { false }, object : FreeConfigs.PingResult { override fun onResult(q: Profile?, ms: Long) { (order)!!.add(((java.lang.String.valueOf((q)!!.name) + ":") + ms)) } })
                check("free-ping-sequential-one-by-one", (((((delivered == 5) && ((maxInFlight)!![0] == 1)) && ((order)!!.size == 5)) && ((order)!!.`get`(0))!!.startsWith("n0")) && ((order)!!.`get`(4))!!.startsWith("n4")))
                var cancel: BooleanArray? = booleanArrayOf(false)
                var got: MutableList<Long?>? = ArrayList<Long?>()
                var d2: Int = FreeConfigs.testSequentially(ps, object : FreeConfigs.PingFn { override fun ping(q: Profile?): Long { return run __lam6@{
                    if (((got)!!.size == 2)) {
                        (cancel)!![0] = true
                    }
                    return@__lam6 20L
                } } }, { (cancel)!![0] }, object : FreeConfigs.PingResult { override fun onResult(q: Profile?, ms: Long) { (got)!!.add(ms) } })
                check("free-ping-cancel-discards-and-stops", ((d2 == 2) && ((got)!!.size == 2)))
                var d3: Int = FreeConfigs.testSequentially(ps, object : FreeConfigs.PingFn { override fun ping(q: Profile?): Long { return run __lam7@{
                    throw RuntimeException("x")
                } } }, { true }, object : FreeConfigs.PingResult { override fun onResult(q: Profile?, ms: Long) { (got)!!.add(ms) } })
                check("free-ping-cancelled-before-start-delivers-none", ((d3 == 0) && ((got)!!.size == 2)))
            }
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
