package com.ali.icyng

import java.util.*
import java.io.*
import java.nio.file.*

open class V273Test {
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
        internal @JvmStatic fun prof(id: String?, name: String?): Profile? {
            var p: Profile? = Profile()
            (p)!!.protocol = "vless"
            (p)!!.address = "h.example.com"
            (p)!!.port = 443
            (p)!!.name = name
            (p)!!.credential = "11111111-1111-1111-1111-111111111111"
            (p)!!.id = id
            return p
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Organize: confirmed count caps fresh cleanup; missing-id removable.
            var preview: MutableList<Profile?>? = ArrayList<Profile?>(java.util.Arrays.asList(prof("x", "a"), prof("x", "b")))
            var plan: Organize.CleanupPlan? = Organize.planCleanup(preview)
            var fresh: MutableList<Profile?>? = ArrayList<Profile?>(java.util.Arrays.asList(prof("x", "a"), prof("x", "b"), prof("x", "late")))
            var removed: Int = Organize.applyCleanupFresh(fresh, plan)
            check("cleanup-count-cap", ((removed == 1) && ((fresh)!!.size == 2)))
            var noId: Profile? = prof("", "noid")
            (noId)!!.address = ""
            (noId)!!.port = 0
            var plan2: Organize.CleanupPlan? = Organize.planCleanup(ArrayList<Profile?>(java.util.Arrays.asList(noId)))
            var fresh2: MutableList<Profile?>? = ArrayList<Profile?>(java.util.Arrays.asList((noId)!!.copy(), prof("y", "keep")))
            check("cleanup-missing-id", (((Organize.applyCleanupFresh(fresh2, plan2) == 1) && ((fresh2)!!.size == 1)) && "y".equals(((fresh2)!!.`get`(0))!!.id)))
            // Aether identity: commented fields are not fields.
            var commented: String? = "# wg_private_key = \"x\"\n# wg_peer_public_key = \"y\"\n"
            var wgPriv: String? = B64.encode(ByteArray(32))
            var pubBytes: ByteArray? = ByteArray(32)
            Arrays.fill(pubBytes, (7).toByte())
            var wgPub: String? = B64.encode(pubBytes)
            check("identity-comment-not-field", !(AetherEngine.identityHasKeyField(commented, wgPriv, wgPub)))
            check("identity-real-field", AetherEngine.identityHasKeyField("wg_private_key = \"x\"\n", wgPriv, ""))
            // MASQUE public-only with empty state dir must error.
            var dir: Path? = Files.createTempDirectory("icy273")
            var mp: Profile? = Profile()
            (mp)!!.protocol = "aether"
            var masquePub: ByteArray? = ByteArray(91)
            Arrays.fill(masquePub, (3).toByte())
            ((mp)!!.params)!!.put("publicKey", B64.encode(masquePub))
            check("masque-public-empty-state", "warp-identity-missing".equals(AetherEngine.applyWarpKeys((dir)!!.toFile(), mp)))
            Files.write(((dir)!!.resolve("identity.toml"))!!, "key_pem = \"x\"\n".toByteArray(charset("UTF-8")))
            check("masque-public-with-identity", "".equals(AetherEngine.applyWarpKeys((dir)!!.toFile(), mp)))
            // AntiDpi ECH strict base64.
            __loop1@ for (bad in arrayOf("====", "A", "QUJD====", "Q UJD", "QUJD+")) {
                var d: AntiDpi? = AntiDpi()
                (d)!!.echConfig = bad
                check(("ech-reject-" + bad), ((d)!!.validate())!!.contains("bad-ech"))
            }
            __loop2@ for (good in arrayOf("QUJD", "QUJDRA==", "QUJDRA", "-_8=", "off", "auto")) {
                var d: AntiDpi? = AntiDpi()
                (d)!!.echConfig = good
                check(("ech-accept-" + good), !(((d)!!.validate())!!.contains("bad-ech")))
            }
            // Routing geoip:private decidable offline.
            var r: Routing.Rule? = Routing.Rule("priv", Routing.ACTION_DIRECT)
            ((r)!!.ips)!!.add("geoip:private")
            var rules: MutableList<Routing.Rule?>? = java.util.Arrays.asList(r)
            check("geoip-private-public-nomatch", ((Routing.evaluate(rules, "", "8.8.8.8", 443, "tcp"))!!.verdict == Routing.Verdict.NO_MATCH))
            check("geoip-private-private-match", ((Routing.evaluate(rules, "", "192.168.1.5", 443, "tcp"))!!.verdict == Routing.Verdict.MATCH))
            check("geoip-private-unknown-geo", ((Routing.evaluate(rules, "", "", 443, "tcp"))!!.verdict == Routing.Verdict.GEO_CORE_DECIDES))
            check("expand-ipv6-strict", ((((Routing.expandIpv6(":::") == null) && (Routing.expandIpv6("1:") == null)) && (Routing.expandIpv6("12345::") == null)) && (Routing.expandIpv6("2001:db8::1") != null)))
            // AetherEditor hop/address validation.
            var f: AetherEditor.Fields? = AetherEditor.Fields()
            (f)!!.protocol = "mim"
            (f)!!.outerHop = "[::1]:99999"
            (f)!!.innerHop = "[::2]:0"
            var errs: MutableList<String?>? = AetherEditor.validate(f)
            check("hop-port-range", ((errs)!!.contains("outer-hop") && (errs)!!.contains("inner-hop")))
            var f2: AetherEditor.Fields? = AetherEditor.Fields()
            (f2)!!.protocol = "mim"
            (f2)!!.outerHop = "[:::]:443"
            (f2)!!.innerHop = "[2001:db8::2]:443"
            check("hop-ipv6-strict", ((AetherEditor.validate(f2))!!.contains("outer-hop") && !((AetherEditor.validate(f2))!!.contains("inner-hop"))))
            var f3: AetherEditor.Fields? = AetherEditor.Fields()
            (f3)!!.address = "-evil host/path"
            (f3)!!.port = 443
            check("aether-address-validate", (AetherEditor.validate(f3))!!.contains("address"))
            check("tuic-removed", Profile.isRemovedProtocol("tuic") && Profile.parse("tuic://11111111-1111-1111-1111-111111111111:pw@h.example.com:443#t") == null)
            // StoreData headers: CR/LF, bad key, non-string dropped+counted.
            var json: String? = (("{\"subscriptions\":[{\"url\":\"https://example.com/sub\"," + "\"customHeaders\":{\"X-Ok\":\"v\",\"X-Bad\":\"a\\r\\nInjected: 1\",") + "\"Bad Key\":\"v\",\"X-Num\":123,\"X-Obj\":{\"a\":1}}}]}")
            var d: StoreData.Data? = StoreData.decode(json)
            check("header-crlf-type-dropped", ((((((d)!!.subscriptions)!!.size == 1) && (((((d)!!.subscriptions)!!.`get`(0))!!.customHeaders)!!.size == 1)) && "v".equals(((((d)!!.subscriptions)!!.`get`(0))!!.customHeaders)!!.`get`("X-Ok"))) && ((d)!!.droppedRecords >= 4)))
            // ManualProfile validAddress strict.
            __loop3@ for (bad in arrayOf(":::", "[::: ]".replace(" ", ""), "1::2::3", "12345::", "a_b.example.com", "-bad.example.com", "bad-.example.com", "999.1.1.1", "1.2.3", (repeat("a", 64) + ".example.com"))) {
                var mf: ManualProfile.Fields? = ManualProfile.Fields()
                (mf)!!.protocol = "trojan"
                (mf)!!.name = "S"
                (mf)!!.address = bad
                (mf)!!.port = "443"
                (mf)!!.password = "synthetic"
                check(("addr273-reject-" + bad), (ManualProfile.validate(mf))!!.contains("address"))
            }
            __loop4@ for (good in arrayOf("h.example.com", "2001:db8::1", "[2001:db8::1]", "::ffff:8.8.8.8", "localhost")) {
                var mf: ManualProfile.Fields? = ManualProfile.Fields()
                (mf)!!.protocol = "trojan"
                (mf)!!.name = "S"
                (mf)!!.address = good
                (mf)!!.port = "443"
                (mf)!!.password = "synthetic"
                check(("addr273-accept-" + good), !((ManualProfile.validate(mf))!!.contains("address")))
            }
            // Whitespace-only secret rejected; edge-space secret kept.
            var ws: ManualProfile.Fields? = ManualProfile.Fields()
            (ws)!!.protocol = "trojan"
            (ws)!!.name = "S"
            (ws)!!.address = "h.example.com"
            (ws)!!.port = "443"
            (ws)!!.password = "   "
            check("secret-whitespace-only", (ManualProfile.validate(ws))!!.contains("password"))
            (ws)!!.password = "  pw  "
            check("secret-edge-space-ok", (ManualProfile.validate(ws))!!.isEmpty())
            // --- Audit 1: Clash YAML rejected, StoreData link fallback,
            // GeoUpdate recovery, Health redact, Xray raw header ---
            var clash: String? = ((((((((((("proxies:\n  - name: ss1\n    type: ss\n" + "    server: example.com\n    port: 8388\n") + "    cipher: aes-256-gcm\n    password: secretpw\n") + "  - name: rl1\n    type: vless\n    server: example.com\n") + "    port: 443\n") + "    uuid: 11111111-1111-1111-1111-111111111111\n") + "    network: tcp\n    tls: true\n") + "    reality-opts:\n") + "      public-key: ") + (B64.encode(ByteArray(32)))!!.replace("=", "")) + "\n") + "      short-id: ab12\n")
            var cl: Profile.ImportResult? = Profile.parseImportResult(clash)
            check("clash-yaml-not-imported", ((cl)!!.profiles)!!.isEmpty())
            check("clash-yaml-truncated-invalid", ((cl)!!.truncated && (cl)!!.invalid >= 1))
            var storeJson: String? = ((("{\"profiles\":[{\"link\":" + "\"vless://11111111-1111-1111-1111-111111111111@example.com:443") + "?security=tls#Synthetic\",\"protocol\":\"vless\",") + "\"params\":{},\"address\":\"\",\"port\":0}]}")
            var sd: StoreData.Data? = StoreData.decode(storeJson)
            check("storedata-link-fallback", ((((sd)!!.profiles)!!.size == 1) && "example.com".equals((((sd)!!.profiles)!!.`get`(0))!!.address)))
            var gdir: Path? = Files.createTempDirectory("icy273geo")
            Files.write(((gdir)!!.resolve("geoip.dat"))!!, "HEALTHY".toByteArray(charset("UTF-8")))
            Files.write(((gdir)!!.resolve("geoip.dat.setbak.tmp"))!!, "OLD".toByteArray(charset("UTF-8")))
            GeoUpdate.recoverGeoSet((gdir)!!.toFile())
            check("geo-partial-snapshot-ignored", ("HEALTHY".equals(String((Files.readAllBytes((gdir)!!.resolve("geoip.dat")))!!, charset("UTF-8"))) && !(Files.exists((gdir)!!.resolve("geoip.dat.setbak.tmp")))))
            Files.write(((gdir)!!.resolve("geoip.dat"))!!, "NEW".toByteArray(charset("UTF-8")))
            Files.write(((gdir)!!.resolve("geoip.dat.updated"))!!, "newhash".toByteArray(charset("UTF-8")))
            Files.write(((gdir)!!.resolve("geoip.dat.setbak"))!!, "OLDSET".toByteArray(charset("UTF-8")))
            Files.write(((gdir)!!.resolve("geoip.dat.setbak.marker"))!!, "oldhash".toByteArray(charset("UTF-8")))
            GeoUpdate.recoverGeoSet((gdir)!!.toFile())
            check("geo-recovery-restores-marker", ("OLDSET".equals(String((Files.readAllBytes((gdir)!!.resolve("geoip.dat")))!!, charset("UTF-8"))) && "oldhash".equals(String((Files.readAllBytes((gdir)!!.resolve("geoip.dat.updated")))!!, charset("UTF-8")))))
            var red: String? = Health.redact("{\"password\":\"a\\\"SECRETREST123\"}")
            check("redact-escaped-json-secret", !((red)!!.contains("SECRETREST123")))
            var raw: Profile? = Profile.parse((("vless://11111111-1111-1111-1111-111111111111" + "@example.com:443?type=tcp&headerType=http&host=cdn.example.com") + "&path=/ws&security=tls#R"))
            var cfg: String? = XrayConfig.build(raw, XrayConfig.Options())
            check("xray-raw-header-http", (((cfg)!!.contains("rawSettings") && (cfg)!!.contains("cdn.example.com")) && (cfg)!!.contains("/ws")))
            (System.out)!!.println((((("V273Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
        internal @JvmStatic fun repeat(s: String?, n: Int): String? {
            var b: StringBuilder? = StringBuilder()
            var i____loop5: Int = 0
            __loop5@ while ((i____loop5 < n)) {
                (b)!!.append(s)
                i____loop5++
            }
            return (b)!!.toString()
        }
    }
}
