package com.ali.icyng

import java.util.*

open class V276Test {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(n: String?, c: Boolean) {
            if (c) {
                passed++
                (System.out)!!.println(("PASS " + n))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + n))
            }
        }
        internal @JvmStatic fun find(ps: MutableList<Profile?>?, proto: String?): Profile? {
            __loop1@ for (p in (ps)!!) {
                if ((proto)!!.equals((p)!!.protocol)) {
                    return p
                }
            }
            return null
        }
        @JvmStatic fun main(a: Array<String?>?) {
            var uuid: String? = "11111111-1111-1111-1111-111111111111"
            // 1 full typed config: rejected entirely,
            // not one Xray custom profile.
            var wgKey: String? = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            var typedCfg: String? = (((((((((((((((("{\"log\":{\"level\":\"info\"}," + "\"inbounds\":[{\"type\":\"tun\",\"tag\":\"tun-in\"}],") + "\"outbounds\":[{\"type\":\"vless\",\"tag\":\"sb-vless\",") + "\"server\":\"sb.example.com\",\"server_port\":443,\"uuid\":\"") + uuid) + "\",") + "\"tls\":{\"enabled\":true,\"server_name\":\"sb.example.com\"}},") + "{\"type\":\"direct\",\"tag\":\"direct\"}],") + "\"endpoints\":[{\"type\":\"wireguard\",\"tag\":\"sb-wg\",") + "\"address\":[\"10.0.0.2/32\"],\"private_key\":\"") + wgKey) + "\",") + "\"peers\":[{\"address\":\"wg.example.com\",\"port\":51820,") + "\"public_key\":\"") + wgKey) + "\",\"allowed_ips\":[\"0.0.0.0/0\"]}]}],") + "\"route\":{\"final\":\"sb-vless\"}}")
            var sb: MutableList<Profile?>? = Profile.parseJsonImport(typedCfg)
            check("typed-full-not-custom", (find(sb, "custom") == null))
            check("typed-full-vless-rejected", find(sb, "vless") == null)
            var wg: Profile? = find(sb, "wireguard")
            check("typed-full-wg-rejected", wg == null)
            // Xray full config still becomes custom.
            var xray: String? = ("{\"inbounds\":[{\"protocol\":\"socks\",\"port\":10808}]," + "\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"direct\"}]}")
            var xr: MutableList<Profile?>? = Profile.parseJsonImport(xray)
            check("xray-full-still-custom", (((xr)!!.size == 1) && "custom".equals(((xr)!!.`get`(0))!!.protocol)))
            // 2+3 Clash YAML removed: not imported, truncated.
            var clash: String? = "proxies:\n- name: main\ntype: vless\nserver: main.example.com\nport: 443\nuuid: " + uuid + "\\n"
            var cl: Profile.ImportResult? = Profile.parseImportResult(clash)
            check("clash-yaml-not-imported", ((cl)!!.profiles)!!.isEmpty() && (cl)!!.truncated && (cl)!!.invalid >= 1)
            // Typed dialer-proxy detour rejected with typed import.
            var typedDetour: MutableList<Profile?>? = Profile.parseImport("{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"main\",\"server\":\"main.example.com\",\"server_port\":443,\"uuid\":\"" + uuid + "\",\"detour\":\"hop\",\"transport\":{\"type\":\"xhttp\",\"path\":\"/xh-path\",\"host\":\"xh.example.com\",\"mode\":\"packet-up\"},\"tls\":{\"enabled\":true,\"server_name\":\"main.example.com\"}},{\"type\":\"socks\",\"tag\":\"hop\",\"server\":\"hop.example.com\",\"server_port\":1080,\"username\":\"u1\",\"password\":\"p1\"}]}")
            var main: Profile? = if ((typedDetour)!!.isEmpty()) null else (typedDetour)!!.get(0)
            check("typed-xhttp-rejected", main == null)
            check("typed-dialer-rejected", (typedDetour)!!.isEmpty())
            // 4 Trojan without TLS (typed, Xray)
            var sbTrojan: String? = ("{\"type\":\"trojan\",\"tag\":\"t1\"," + "\"server\":\"t.example.com\",\"server_port\":443,\"password\":\"pw123456\"}")
            var t1: MutableList<Profile?>? = Profile.parseJsonImport(sbTrojan)
            check("trojan-typed-plain-rejected", ((t1)!!.isEmpty()))
            var sbTrojanTls: String? = (("{\"type\":\"trojan\",\"tag\":\"t2\"," + "\"server\":\"t.example.com\",\"server_port\":443,\"password\":\"pw123456\",") + "\"tls\":{\"enabled\":true,\"server_name\":\"t.example.com\"}}")
            var t2: MutableList<Profile?>? = Profile.parseJsonImport(sbTrojanTls)
            check("trojan-typed-tls-rejected", ((t2)!!.isEmpty()))
            var xrTrojan: String? = ((("{\"protocol\":\"trojan\",\"tag\":\"t3\",\"settings\":" + "{\"servers\":[{\"address\":\"t.example.com\",\"port\":443,") + "\"password\":\"pw123456\"}]},\"streamSettings\":") + "{\"network\":\"tcp\",\"security\":\"none\"}}")
            var t3: MutableList<Profile?>? = Profile.parseJsonImport(xrTrojan)
            check("trojan-xray-plain", (((t3)!!.size == 1) && "customoutbound".equals(((t3)!!.`get`(0))!!.protocol)))
            check("trojan-link-tls-default", (XrayConfig.build(Profile.parse("trojan://pw123456@example.com:443#t"), XrayConfig.Options()))!!.contains("tlsSettings"))
            // Mihomo default (v2.80)
            check("trojan-plain-unsafe-flag", (((t3)!!.size == 1) && (((t3)!!.`get`(0))!!.unsafeReasons())!!.contains("no-security")))
            // 5 manual alias normalization + dead quic removed
            check("quic-not-offered", !((java.util.Arrays.asList(*(ManualProfile.TRANSPORTS)!!))!!.contains("quic")))
            var alias: Profile? = Profile()
            (alias)!!.protocol = "vless"
            (alias)!!.address = "a.example.com"
            (alias)!!.port = 443
            (alias)!!.credential = uuid
            (alias)!!.name = "alias"
            ((alias)!!.params)!!.put("type", "websocket")
            ((alias)!!.params)!!.put("security", "TLS")
            ((alias)!!.params)!!.put("path", "/ws")
            ((alias)!!.params)!!.put("host", "a.example.com")
            (alias)!!.refreshId()
            var f: ManualProfile.Fields? = ManualProfile.fromProfile(alias)
            check("alias-transport-ws", "ws".equals((f)!!.transport))
            check("alias-security-tls", "tls".equals((f)!!.security))
            var edited: Profile? = ManualProfile.toEditedProfile(f)
            check("alias-edit-keeps-ws-tls", (((edited != null) && "ws".equals((edited)!!.`param`("type"))) && "tls".equals((edited)!!.`param`("security"))))
            var sp: Profile? = Profile()
            (sp)!!.protocol = "vless"
            (sp)!!.address = "a.example.com"
            (sp)!!.port = 443
            (sp)!!.credential = uuid
            (sp)!!.name = "sp"
            ((sp)!!.params)!!.put("type", "splithttp")
            ((sp)!!.params)!!.put("security", "reality")
            ((sp)!!.params)!!.put("pbk", wgKey)
            (sp)!!.refreshId()
            check("alias-splithttp-xhttp", "xhttp".equals((ManualProfile.fromProfile(sp))!!.transport))
            var qf: ManualProfile.Fields? = ManualProfile.fromProfile(alias)
            (qf)!!.transport = "quic"
            check("quic-validate-rejected", (ManualProfile.validate(qf))!!.contains("transport"))
            // 6 override duplicate / selected remap
            var sub: Subscription? = Subscription("https://example.com/sub")
            var old: Profile? = Profile()
            (old)!!.protocol = "vless"
            (old)!!.address = "orig.example.com"
            (old)!!.port = 443
            (old)!!.credential = uuid
            (old)!!.name = "sel"
            (old)!!.manual = false
            (old)!!.subscriptionId = (sub)!!.id
            (old)!!.subscription = (sub)!!.url
            (old)!!.refreshId()
            var fresh: Profile? = (old)!!.copy()
            (fresh)!!.pingMs = (99).toLong()
            (sub)!!.overrideAddress = "cdn.example.com"
            (sub)!!.overridePort = 8443
            var mr: Subscription.MergeResult? = Subscription.merge(ArrayList<Profile?>(java.util.Arrays.asList(old)), sub, ArrayList<Profile?>(java.util.Arrays.asList(fresh)), (old)!!.id)
            check("override-no-duplicate", (((mr)!!.profiles)!!.size == 1))
            check("override-selected-remapped", ((((((mr)!!.profiles)!!.size == 1) && ((mr)!!.selectedId)!!.equals((((mr)!!.profiles)!!.`get`(0))!!.id)) && "cdn.example.com".equals((((mr)!!.profiles)!!.`get`(0))!!.address)) && ((((mr)!!.profiles)!!.`get`(0))!!.port == 8443)))
            check("override-ping-cleared", ((((mr)!!.profiles)!!.size == 1) && ((((mr)!!.profiles)!!.`get`(0))!!.pingMs == (-(2)).toLong())))
            // 7 previous URL can be added again after edit
            var editedSub: Subscription? = Subscription("https://example.com/old")
            var stableId: String? = (editedSub)!!.id
            (editedSub)!!.editNameAndUrl("renamed", "https://example.com/new")
            check("edit-stable-id", (stableId)!!.equals((editedSub)!!.id))
            var readded: Subscription? = Subscription.resolveForAdd(java.util.Arrays.asList(editedSub), "https://example.com/old")
            check("previous-url-readdable", (((readded != editedSub) && "https://example.com/old".equals((readded)!!.url)) && !(((readded)!!.id)!!.equals((editedSub)!!.id))))
            var same: Subscription? = Subscription.resolveForAdd(java.util.Arrays.asList(editedSub), "https://example.com/new")
            check("same-url-reuses-record", (same == editedSub))
            // fresh audit: redaction prefixes + short URL token
            check("redact-client-secret", !((Health.redact("client_secret=abc123"))!!.contains("abc123")))
            check("redact-auth-token", !((Health.redact("auth_token: abc123"))!!.contains("abc123")))
            check("redact-session-token", !((Health.redact("session_token=abc123"))!!.contains("abc123")))
            check("redact-json-client-secret", !((Health.redact("{\"client_secret\":\"abc123\"}"))!!.contains("abc123")))
            check("redact-url-short-token", !((Health.redact("see https://example.com/abc123def456 end"))!!.contains("abc123def456")))
            check("redact-keeps-plain-text", (Health.redact("connection failed on port 443"))!!.contains("port 443"))
            // feedback URL cap
            var big: StringBuilder? = StringBuilder()
            var i____loop3: Int = 0
            __loop3@ while ((i____loop3 < 400)) {
                (((big)!!.append("گزارش خطای اتصال شماره "))!!.append(i____loop3))!!.append("\n")
                i____loop3++
            }
            var gh: String? = Feedback.githubIssueUrl("t", (big)!!.toString())
            check("feedback-github-url-capped", (((gh)!!.length <= 7600) && (gh)!!.contains("truncated")))
            check("feedback-telegram-url-capped", ((Feedback.telegramShareUrl((big)!!.toString()))!!.length <= 7600))
            check("feedback-short-unchanged", (Feedback.githubIssueUrl("t", "hello"))!!.contains("hello"))
            // Removed-protocol detour hops explicit rejection.
            for (removedHop in arrayOf("tuic", "anytls", "shadowtls", "naive")) {
                var hop: Profile? = Profile()
                (hop)!!.protocol = removedHop
                (hop)!!.address = "h.example.com"
                (hop)!!.port = 443
                (hop)!!.credential = "pw123456"
                (hop)!!.refreshId()
                var mainHop: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?security=tls&sni=example.com#mh"))
                if ((mainHop != null)) Profile.foldDetourProfile(mainHop, hop)
                check("detour-removed-hop-rejected-" + removedHop, ((mainHop != null) && "1".equals((mainHop)!!.param("detour_broken")) && !((mainHop)!!.isConnectable())))
            }
            // updater asset bound to tag
            var rel: Updater.Release? = Updater.Release()
            (rel)!!.tag = "v2.76"
            var oldA: Updater.Asset? = Updater.Asset()
            (oldA)!!.name = "IcyNG-v2.70-arm64-v8a.apk"
            var newA: Updater.Asset? = Updater.Asset()
            (newA)!!.name = "IcyNG-v2.76-arm64-v8a.apk"
            ((rel)!!.assets)!!.add(oldA)
            ((rel)!!.assets)!!.add(newA)
            check("updater-asset-tag-bound", (Updater.selectAsset(rel, "arm64-v8a") == newA))
            var rel2: Updater.Release? = Updater.Release()
            (rel2)!!.tag = "v2.76"
            var plainOld: Updater.Asset? = Updater.Asset()
            (plainOld)!!.name = "IcyNG-v2.70.apk"
            var plainNew: Updater.Asset? = Updater.Asset()
            (plainNew)!!.name = "IcyNG-v2.76.apk"
            ((rel2)!!.assets)!!.add(plainOld)
            ((rel2)!!.assets)!!.add(plainNew)
            check("updater-plain-tag-bound", (Updater.selectAsset(rel2, "") == plainNew))
            // geo internal names + imported marker
            check("geo-internal-names", (((GeoUpdate.isInternalAssetName("geoip.dat.updated") && GeoUpdate.isInternalAssetName("geoip.dat.setbak")) && GeoUpdate.isInternalAssetName("geoip.dat.bundled.bak")) && !(GeoUpdate.isInternalAssetName("geoip.dat"))))
            var gdir: java.io.File? = (java.nio.file.Files.createTempDirectory("geo276"))!!.toFile()
            var gf: java.io.File? = java.io.File(gdir, "geoip.dat")
            java.nio.file.Files.write(((gf)!!.toPath())!!, "manual-geo-content".toByteArray(charset("UTF-8")))
            java.nio.file.Files.write((java.io.File(gdir, "geoip.dat.updated").toPath())!!, "0000000000000000000000000000000000000000000000000000000000000000\n".toByteArray(charset("UTF-8")))
            check("geo-stale-marker-not-updated", !(GeoUpdate.isGeoUpdated(gdir, "geoip.dat")))
            check("geo-import-marker", (GeoUpdate.markImportedGeo(gdir, "geoip.dat") && GeoUpdate.isGeoUpdated(gdir, "geoip.dat")))
            // routing domain validation
            var badDomains: Array<String?>? = arrayOf("*.example.com", "example.com/path", "example..com", "domain:..ir", "domain:-", "domain:example..com", "full:-x.com", "-bad.com")
            var allBad: Boolean = true
            __loop4@ for (bd in (badDomains)!!) {
                var rr: Routing.Rule? = Routing.Rule("x", Routing.ACTION_BLOCK)
                ((rr)!!.domains)!!.add(bd)
                if ((Routing.validate(rr))!!.isEmpty()) {
                    allBad = false
                }
            }
            check("routing-bad-domains-rejected", allBad)
            var goodDomains: Array<String?>? = arrayOf("example.com", "domain:.ir", "domain:example.com", "full:a.example.com", "domain:local", "keyword:ads", "geosite:category-ir")
            var allGood: Boolean = true
            __loop5@ for (gd in (goodDomains)!!) {
                var rr: Routing.Rule? = Routing.Rule("x", Routing.ACTION_DIRECT)
                ((rr)!!.domains)!!.add(gd)
                if (!((Routing.validate(rr))!!.isEmpty())) {
                    allGood = false
                }
            }
            check("routing-good-domains-ok", allGood)
            // custom config DNS 53 injection
            var custom: Profile? = Profile()
            (custom)!!.protocol = "custom"
            (custom)!!.name = "c"
            ((custom)!!.params)!!.put("rawConfig", (((("{\"inbounds\":[{\"protocol\":\"socks\",\"port\":10808,\"tag\":\"in1\"}]," + "\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"s.example.com\",\"port\":443,\"users\":[{\"id\":\"") + uuid) + "\"}]}]}},") + "{\"protocol\":\"freedom\",\"tag\":\"direct\"}],\"routing\":{\"rules\":[]}}"))
            (custom)!!.refreshId()
            var customCfg: String? = XrayConfig.build(custom, XrayConfig.Options())
            check("custom-dns53-rule", ((customCfg)!!.contains("\"port\":\"53\"") && (customCfg)!!.contains("\"protocol\":\"dns\"")))
            check("custom-dns53-before-direct", (((customCfg)!!.indexOf("\"port\":\"53\"") < (customCfg)!!.lastIndexOf("\"outboundTag\":\"direct\"")) || !((customCfg)!!.contains("\"outboundTag\":\"direct\""))))
            // Clash YAML bodies never import (vc32700).
            check("clash-flow-not-imported", (Profile.parseImport("proxies:\n- name: f1\ntype: vless\nserver: f.example.com\nport: 443\nuuid: " + uuid + "\\n"))!!.isEmpty())
            check("clash-inline-not-imported", (Profile.parseImport("proxies: [{name: i1, type: trojan, server: i.example.com, port: 443, password: pw123456}]\\n"))!!.isEmpty())
            // addManual duplicate manual
            var subP: Profile? = Profile()
            (subP)!!.protocol = "vless"
            (subP)!!.address = "s.example.com"
            (subP)!!.port = 443
            (subP)!!.credential = uuid
            (subP)!!.subscriptionId = "sub1"
            (subP)!!.refreshId()
            var cur: MutableList<Profile?>? = ArrayList<Profile?>()
            (cur)!!.add(subP)
            var dup: Profile? = (subP)!!.copy()
            (dup)!!.manual = false
            var addedManual: Int = Subscription.addManual(cur, java.util.Arrays.asList(dup))
            check("addmanual-duplicate-manual", (((addedManual == 0) && ((cur)!!.size == 1)) && ((cur)!!.`get`(0))!!.manual))
            // xhttp extra JSON
            var xh: String? = (("{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"x\",\"settings\":{\"vnext\":[{\"address\":\"x.example.com\",\"port\":443,\"users\":[{\"id\":\"" + uuid) + "\"}]}]},\"streamSettings\":{\"network\":\"xhttp\",\"security\":\"tls\",\"xhttpSettings\":{\"path\":\"/p\",\"host\":\"x.example.com\",\"mode\":\"packet-up\",\"extra\":{\"xmux\":{\"maxConcurrency\":4}}}}}]}")
            var xhp: MutableList<Profile?>? = Profile.parseJsonImport(xh)
            check("xray-xhttp-extra-kept", (((xhp)!!.size == 1) && (((xhp)!!.`get`(0))!!.`param`("extra"))!!.contains("xmux")))
            // connectability validation
            var badWg: Profile? = Profile()
            (badWg)!!.protocol = "wireguard"
            (badWg)!!.address = "1.2.3.4"
            (badWg)!!.port = 51820
            (badWg)!!.credential = "not-a-key"
            ((badWg)!!.params)!!.put("publicKey", "bad")
            (badWg)!!.refreshId()
            check("wg-bad-key-not-ready", !((badWg)!!.isConnectable()))
            var badSs: Profile? = Profile()
            (badSs)!!.protocol = "shadowsocks"
            (badSs)!!.address = "s.example.com"
            (badSs)!!.port = 8388
            (badSs)!!.credential = "pw"
            (badSs)!!.refreshId()
            check("ss-no-method-not-ready", !((badSs)!!.isConnectable()))
            var badVl: Profile? = Profile()
            (badVl)!!.protocol = "vless"
            (badVl)!!.address = "s.example.com"
            (badVl)!!.port = 443
            (badVl)!!.credential = ""
            (badVl)!!.refreshId()
            check("vless-no-cred-not-ready", !((badVl)!!.isConnectable()))
            // name sanitize bidi/long via share link
            var longName: StringBuilder? = StringBuilder()
            var i____loop6: Int = 0
            __loop6@ while ((i____loop6 < 500)) { (longName)!!.append('a'); i____loop6++ }
            var longP: Profile? = Profile.parse("trojan://pw123456@l.example.com:443#" + longName)
            check("name-capped", ((longP != null) && (((longP)!!.name)!!.length <= 128)))
            // header count validate
            var hs: Subscription? = Subscription()
            (hs)!!.url = "https://example.com/sub"
            var i____loop7: Int = 0
            __loop7@ while ((i____loop7 < 33)) {
                ((hs)!!.customHeaders)!!.put(("X-H-" + i____loop7), "v")
                i____loop7++
            }
            check("sub-header-count-invalid", ((hs)!!.validateEdit())!!.contains("header"))
            // JSON array of links
            var arr: MutableList<Profile?>? = Profile.parseImport((("[\"vless://" + uuid) + "@a.example.com:443?security=tls#a\",\"trojan://pw123456@b.example.com:443#b\"]"))
            check("json-array-links", ((arr)!!.size == 2))
            (System.out)!!.println((((("V276: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
