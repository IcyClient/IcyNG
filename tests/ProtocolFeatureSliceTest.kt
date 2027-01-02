package com.ali.icyng

/** Protocol/feature slice: hysteria v1, v2rayn, install-sub,
 *  subscription enabled/regex, SOCKS inbound creds, ECH outbound,
 *  custom outbound, policy group, routing process/protocol/locked,
 *  browser dialer gate, user assets, Aether keys args. */
open class ProtocolFeatureSliceTest {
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
        internal @JvmStatic fun b64(s: String): String {
            return java.util.Base64.getEncoder()
                .encodeToString(s.toByteArray(Charsets.UTF_8))
        }
        @JvmStatic fun main(args: Array<String?>?) {
            // ---- hysteria:// v1: parse/keep, real engine path
            var hy1: Profile? = Profile.parse(
                "hysteria://secret@example.com:443?sni=example.com#HY1x")
            check("hy1 parsed", hy1 != null
                && (hy1)!!.protocol.equals("hysteria"))
            check("hy1 badge", (hy1)!!.badge().equals("HY1"))
            check("hy1 binary missing explicit",
                !Hysteria1Engine.available(null) &&
                    !Hysteria1Engine.available("") &&
                    !Hysteria1Engine.available("/nonexistent-hy1-dir") &&
                    java.io.File("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
                        .readText()
                        .contains("NR:hysteria1-engine-missing"))
            check("hy1 ready with binary", (hy1)!!.connectability()
                .equals("ready") && XrayConfig.needsEngine(hy1))
            check("hy1 share scheme", (hy1)!!.toLink()!!
                .startsWith("hysteria://"))
            var hyThrew: Boolean = false
            try {
                XrayConfig.build(hy1, XrayConfig.Options())
            } catch (e: Exception) {
                hyThrew = (e.message ?: "").contains("hysteria-v1-engine-hop")
            }
            check("hy1 bare config explicit engine error", hyThrew)

            // ---- v2rayn:// single + policy group batch linking
            var memberJson: String = "{\"IndexId\":\"m1\",\"ConfigType\":5," + "\"Remarks\":\"MemberOne\",\"Address\":\"example.com\"," + "\"Port\":443,\"Password\":\"11111111-2222-3333-4444-555555555555\"," + "\"Network\":\"tcp\",\"StreamSecurity\":\"tls\",\"Sni\":\"example.com\"}"
            var member: Profile? = Profile.parse("v2rayn://" + b64(memberJson))
            check("v2rayn vless parsed", member != null
                && (member)!!.protocol.equals("vless")
                && (member)!!.name.equals("MemberOne"))
            var groupJson: String = "{\"IndexId\":\"g1\",\"ConfigType\":101," + "\"Remarks\":\"GroupOne\",\"ProtoExtraObj\":" + "{\"MultipleLoad\":3,\"ChildItems\":[\"m1\"]}}"
            var batch: MutableList<Profile?>? = Profile.parseImport(
                "v2rayn://" + b64(memberJson) + "\n" + "v2rayn://" + b64(groupJson))
            var grp: Profile? = null
            for (p in (batch)!!) {
                if (p != null && (p)!!.protocol.equals("policygroup")) grp = p
            }
            check("v2rayn group linked", grp != null
                && ((grp)!!.param("policyGroupFilter") ?: "")
                    .contains("MemberOne")
                && (grp)!!.param("policyGroupType").equals("roundRobin"))
            var orphan: MutableList<Profile?>? = Profile.parseImport(
                "v2rayn://" + b64(groupJson))
            // Finding 37: orphan group kept fail-closed with
            // the missing marker, never silently connectable.
            check("v2rayn orphan group kept fail-closed",
                (orphan)!!.any { it?.protocol == "policygroup" &&
                    it.param("policyGroupMissing") == "1" &&
                    !it.isConnectable() })

            // ---- install-sub scheme (pasted/shared form)
            var inner: String = "https://example.com/sub?token=abc"
            var enc: String = java.net.URLEncoder.encode(inner, "UTF-8")
            check("install-sub unwraps", Subscription
                .importSubscriptionUrl("v2rayng://install-sub?url=" + enc)
                .equals(inner))
            check("install-config unwraps", Subscription
                .importSubscriptionUrl("v2rayng://install-config?url=" + enc)
                .equals(inner))
            check("install-sub rejects http", Subscription
                .importSubscriptionUrl("v2rayng://install-sub?url=" + java.net.URLEncoder.encode(
                        "http://example.com/sub", "UTF-8")).isEmpty())

            // ---- subscription enabled + regex filters
            var sub: Subscription = Subscription()
            sub.url = "https://example.com/sub"
            sub.enabled = false
            check("sub disabled not due", !sub.isDue(0L)
                && sub.nextDueAt(0L) == -1L)
            sub.enabled = true
            sub.filterRegexInclude = "^DE-"
            sub.filterRegexExclude = "slow"
            var de: Profile? = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#DE-fast")
            var fr: Profile? = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#FR-fast")
            var deSlow: Profile? = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#DE-slow")
            var fresh: MutableList<Profile?>? = ArrayList<Profile?>()
            (fresh)!!.add(de); (fresh)!!.add(fr); (fresh)!!.add(deSlow)
            var kept: MutableList<Profile?>? = sub.filterFresh(fresh)
            check("sub regex include/exclude", (kept)!!.size == 1
                && ((kept)!!.get(0))!!.name.equals("DE-fast"))
            sub.filterRegexInclude = "[unclosed"
            check("sub regex invalid validateEdit",
                (sub.validateEdit())!!.contains("filter-regex-include"))
            check("sub regex invalid keeps nothing",
                (sub.filterFresh(fresh))!!.isEmpty())

            // ---- SOCKS inbound credentials (already present)
            var v: Profile? = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com#x")
            var o: XrayConfig.Options = XrayConfig.Options()
            o.lanShare = true
            o.proxyUser = "lanuser"
            o.proxyPass = "lanpass"
            var lanCfg: String? = XrayConfig.build(v, o)
            check("socks inbound accounts", (lanCfg)!!
                .contains("\"user\":\"lanuser\"")
                && (lanCfg)!!.contains("\"pass\":\"lanpass\""))

            // ---- ECH outbound
            var echOut: String = "{\"protocol\":\"vless\",\"tag\":\"x\"," + "\"settings\":{\"vnext\":[{\"address\":\"ech.example.com\"," + "\"port\":443,\"users\":[{\"id\":" + "\"11111111-2222-3333-4444-555555555555\"," + "\"encryption\":\"none\"}]}]},\"streamSettings\":" + "{\"network\":\"tcp\",\"security\":\"tls\"," + "\"tlsSettings\":{\"serverName\":\"ech.example.com\"}}}"
            var echP: Profile? = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443" + "?security=tls&sni=example.com&ech=AAE=&echOutbound=" + java.net.URLEncoder.encode(echOut, "UTF-8") + "#echx")
            check("ech outbound connectable", echP != null
                && (echP)!!.isConnectable())
            var echCfg: String? = XrayConfig.build(echP, XrayConfig.Options())
            check("ech outbound in config", (echCfg)!!
                .contains("\"echConfigList\"")
                && (echCfg)!!.contains("\"echSockopt\"")
                && (echCfg)!!.contains("\"tag\":\"ech-"))
            var echNoCfg: Profile? = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443" + "?security=tls&echOutbound=" + java.net.URLEncoder.encode(echOut, "UTF-8") + "#echy")
            check("ech outbound needs ech", (echNoCfg)!!.connectability()
                .equals("unsupported:ech-outbound-needs-ech"))
            check("ech outbound not in share link",
                !((echP)!!.toLink()!!.contains("ech.example.com"))
                    && (echP)!!.toLink()!!.contains("echOutboundMissing=1"))

            // ---- custom outbound
            var coJson: String = "{\"protocol\":\"trojan\",\"tag\":\"mine\"," + "\"settings\":{\"servers\":[{\"address\":\"co.example.com\"," + "\"port\":443,\"password\":\"pw\"}]},\"streamSettings\":" + "{\"network\":\"tcp\",\"security\":\"tls\"," + "\"tlsSettings\":{\"serverName\":\"co.example.com\"}}}"
            var coList: MutableList<Profile?>? = Profile.parseImport(coJson)
            check("custom outbound import", (coList)!!.size == 1
                && ((coList)!!.get(0))!!.protocol.equals("customoutbound")
                && ((coList)!!.get(0))!!.isConnectable())
            var coCfg: String? = XrayConfig.build(
                (coList)!!.get(0), XrayConfig.Options())
            check("custom outbound in config", (coCfg)!!
                .contains("co.example.com")
                && (coCfg)!!.contains("\"tag\":\"proxy\""))
            check("custom outbound direct rejected",
                try { Profile.validatedOutboundJson(
                    "{\"protocol\":\"freedom\"}"); false
                } catch (e: Exception) { true })
            check("custom outbound routing section rejected",
                try { Profile.validatedOutboundJson(
                    "{\"protocol\":\"trojan\",\"routing\":{}}"); false
                } catch (e: Exception) { true })
            check("custom outbound share is json",
                ((coList)!!.get(0))!!.toLink()!!.contains("co.example.com"))

            // ---- policy group config gen
            var m2: Profile? = Profile.parse(
                "trojan://pw@example.org:443?sni=example.org#MemberTwo")
            var pool: MutableList<Profile?>? = ArrayList<Profile?>()
            (pool)!!.add(de); (pool)!!.add(m2)
            var members: MutableList<Profile?>? =
                XrayConfig.policyGroupMembers(grp, pool)
            check("policy members filter", (members)!!.size == 0
                || (members)!!.size == 1)
            var manual: ManualProfile.Fields = ManualProfile.Fields()
            manual.protocol = "policygroup"
            manual.name = "ManualGroup"
            manual.policyGroupType = "leastPing"
            manual.policyGroupFilter = "Member"
            var mg: Profile? = ManualProfile.toEditedProfile(manual)
            check("policy manual profile", mg != null
                && (mg)!!.protocol.equals("policygroup")
                && (mg)!!.isConnectable())
            var go: XrayConfig.Options = XrayConfig.Options()
            var gpool: MutableList<Profile?>? = ArrayList<Profile?>()
            var mm1: Profile? = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#MemberA")
            var mm2: Profile? = Profile.parse(
                "trojan://pw@example.org:443?sni=example.org#MemberB")
            (gpool)!!.add(mm1); (gpool)!!.add(mm2)
            go.pool = gpool
            var gCfg: String? = XrayConfig.build(mg, go)
            check("policy balancer config", (gCfg)!!
                .contains("\"balancers\"")
                && (gCfg)!!.contains("proxy-0"))
            var emptyThrew: Boolean = false
            try {
                XrayConfig.build(mg, XrayConfig.Options())
            } catch (e: Exception) {
                emptyThrew = (e.message ?: "")
                    .contains("policy-group-empty")
            }
            check("policy empty explicit error", emptyThrew)

            // ---- routing process/protocol/locked + preset
            var rule: Routing.Rule = Routing.Rule("proc", "direct")
            (rule.processes)!!.add("com.example.app")
            (rule.protocols)!!.add("tls")
            rule.locked = true
            check("routing validate ok",
                (Routing.validate(rule) ?: "").isEmpty())
            var badRule: Routing.Rule = Routing.Rule("bad", "direct")
            (badRule.protocols)!!.add("smtp")
            check("routing validate bad protocol",
                (Routing.validate(badRule) ?: "").equals("bad-protocol"))
            var rules: MutableList<Routing.Rule?>? = ArrayList<Routing.Rule?>()
            (rules)!!.add(rule)
            var ev: Routing.EvalResult? = Routing.evaluate(
                rules, "example.com", "", 443, "tcp",
                "com.example.app", "tls")
            check("routing evaluate process/protocol", ev != null
                && (ev)!!.action.equals("direct"))
            var evNo: Routing.EvalResult? = Routing.evaluate(
                rules, "example.com", "", 443, "tcp", "", "")
            check("routing unknown context no match", evNo == null
                || !(evNo)!!.action.equals("direct"))
            var preset: String = Routing.exportPreset(rules)
            check("routing preset export", preset.contains("com.example.app")
                && preset.contains("\"locked\":true"))
            var imp: Routing.PresetImport = Routing.importPreset(
                preset, rules)
            check("routing preset locked wins", (imp.rules)!!.size >= 1
                && ((imp.rules)!!.get(0))!!.locked)

            // ---- browser dialer gate (vc32800 wired: WebView/
            // OkHttp on ws/xhttp only; tcp is an explicit
            // transport error, unknown value stays gated)
            var bd: Profile? = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443" + "?security=tls&browserDialer=WebView#bd")
            check("browser dialer tcp transport gated",
                (bd)!!.connectability()
                    .equals("unsupported:browser-dialer-transport"))
            var bdWs: Profile? = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443" + "?security=tls&type=ws&sni=example.com&path=%2Fws&browserDialer=WebView#bdws")
            check("browser dialer ws ready",
                (bdWs)!!.isConnectable())
            var bdBad: Profile? = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443" + "?security=tls&type=ws&browserDialer=bogus#bdbad")
            check("browser dialer unknown gated",
                (bdBad)!!.connectability()
                    .equals("unsupported:browser-dialer"))
            var bdOff: Profile? = Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443" + "?security=tls&browserDialer=0#bdoff")
            check("browser dialer off ok", (bdOff)!!.isConnectable())

            // ---- user assets model
            var assets: MutableList<StoreData.UserAsset?>? =
                StoreData.parseUserAssets(
                    "custom.dat=https://example.com/custom.dat\n" + "geoip.dat=https://example.com/geoip.dat\n" + "bad.dat=http://example.com/bad.dat\n" + "custom.dat=https://example.com/dup.dat")
            check("user assets parse", (assets)!!.size == 1
                && ((assets)!!.get(0))!!.name.equals("custom.dat"))
            check("user assets serialize", StoreData
                .serializeUserAssets(assets)
                .contains("custom.dat=https://example.com/custom.dat"))
            check("user asset internal rejected", StoreData
                .userAssetError("geosite.dat",
                    "https://example.com/geosite.dat").isNotEmpty())

            // ---- Aether keys args (pure builder)
            var ks: MutableMap<String?, String?> =
                java.util.LinkedHashMap<String?, String?>()
            ks.put("kind", "wg")
            ks.put("enrollAddress", "enroll.example.com:443")
            ks.put("ech", "1")
            var kargs: MutableList<String?>? =
                Profile.aetherKeysArguments(ks)
            var kjoined: String = java.lang.String.join(" ", kargs)
            check("aether keys args", kjoined.contains("--register wg")
                && kjoined.contains("--api-address enroll.example.com:443"))
            var ksBad: MutableMap<String?, String?> =
                java.util.LinkedHashMap<String?, String?>()
            ksBad.put("apiSni", "--evil")
            var ksThrew: Boolean = false
            try {
                Profile.aetherKeysArguments(ksBad)
            } catch (e: Exception) {
                ksThrew = (e.message ?: "").startsWith("aether-keys-")
            }
            check("aether keys flag-like rejected", ksThrew)

            (System.out)!!.println("passed=" + passed + " failed=" + failed)
            if (failed > 0) System.exit(1)
        }
    }
}
