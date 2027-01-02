package com.ali.icyng


/** v2.21 regression tests: MiniJson dup/size caps, canonical B64,
 *  insecure alias case, typed ECH list, AntiDpi validation wiring,
 *  Aether imported-enum validation, log redaction gaps. Synthetic. */
open class V221Test {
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
            // MiniJson duplicate keys rejected
            var dupThrown: Boolean = false
            try {
                MiniJson.parseObject("{\"insecure\":false,\"insecure\":true}")
            } catch (e: IllegalArgumentException) {
                dupThrown = ((e)!!.message)!!.contains("duplicate key")
            }
            check("minijson-duplicate-key-rejected", dupThrown)
            check("minijson-normal-ok", ((MiniJson.parseObject("{\"a\":1,\"b\":2}"))!!.size == 2))
            // MiniJson bool truthy strings
            var bm: MutableMap<String?, Any?>? = MiniJson.parseObject("{\"a\":\"1\",\"b\":\"yes\",\"c\":\"0\",\"d\":\"off\"}")
            check("minijson-bool-strings", (((MiniJson.bool(bm, "a", false) && MiniJson.bool(bm, "b", false)) && !(MiniJson.bool(bm, "c", true))) && !(MiniJson.bool(bm, "d", true))))
            // Canonical base64
            var key: String? = B64.encode(ByteArray(32))
            check("b64-canonical-ok", ((B64.decodeCanonical(key) != null) && ((B64.decodeCanonical(key))!!.size == 32)))
            check("b64-canonical-mixed-alphabet-rejected", (B64.decodeCanonical(((java.lang.String.valueOf((key)!!.substring(0, 10)) + "-") + (key)!!.substring(11))) == null))
            check("b64-canonical-short-rejected", (B64.decodeCanonical("A") == null))
            check("b64-canonical-bad-pad-rejected", (B64.decodeCanonical("AB=C") == null))
            check("wg-key-canonical", (Profile.validWgKey(key) && !(Profile.validWgKey((java.lang.String.valueOf((key)!!.substring(0, 43)) + "-")))))
            // Insecure alias case-insensitive
            var p: Profile? = Profile()
            (p)!!.protocol = "vless"
            ((p)!!.params)!!.put("AllowInsecure", "1")
            check("insecure-alias-case-insensitive", (p)!!.insecureFlag())
            var p2: Profile? = Profile()
            (p2)!!.protocol = "vless"
            ((p2)!!.params)!!.put("SKIPCERTVERIFY", "true")
            check("insecure-alias-upper", (p2)!!.insecureFlag())
            // Xray ECH config list imports to the ech param.
            var echImp: MutableList<Profile?>? = Profile.parseImport("{\"outbounds\":[{\"protocol\":\"trojan\",\"tag\":\"t\",\"settings\":{\"address\":\"a.example.com\",\"port\":443,\"password\":\"pw\"},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"a.example.com\",\"echConfigList\":[\"QUJD\"]}}}]}")
            check("xray-ech-config-list", (!((echImp)!!.isEmpty()) && "QUJD".equals(((echImp)!!.`get`(0))!!.`param`("ech"))))
            // AntiDpi validation: unknown fingerprint / strict / alpn
            var bad: AntiDpi? = AntiDpi()
            (bad)!!.fingerprint = "netscape"
            check("antidpi-bad-fingerprint", ((bad)!!.validate())!!.contains("unknown-fingerprint"))
            var bad2: AntiDpi? = AntiDpi()
            (bad2)!!.decoyStrictRaw = "maybe"
            check("antidpi-bad-strict", ((bad2)!!.validate())!!.contains("unknown-decoy-strict"))
            var good: AntiDpi? = AntiDpi()
            (good)!!.fingerprint = "chrome"
            (good)!!.alpn = "h2,http/1.1"
            check("antidpi-good-clean", ((good)!!.validate())!!.isEmpty())
            // Wired into connect path: streamSettings throws
            var vl: Profile? = Profile.parse((("vless://11111111-2222-3333-4444-" + "555555555555@a.example.com:443?security=tls") + "&sni=a.example.com&fp=netscape#n"))
            var threw: Boolean = false
            try {
                XrayConfig.outbound(vl, "proxy", "", XrayConfig.Options())
            } catch (e: IllegalArgumentException) {
                threw = ((e)!!.message)!!.contains("anti-dpi")
            }
            check("antidpi-wired-into-connect", threw)
            // Global ech=off clears profile ech in merge
            var global: AntiDpi? = AntiDpi()
            (global)!!.echConfig = "off"
            var prof: AntiDpi? = AntiDpi()
            (prof)!!.echConfig = "QUJD"
            check("antidpi-ech-off-clears", (((global)!!.mergedOver(prof))!!.echConfig)!!.isEmpty())
            // Aether imported unknown enum -> unsupported, not ready
            var ae: Profile? = Profile.parse("aether://?protocol=masque&scan=turbo2#t")
            check("aether-unknown-scan", ((ae != null) && "unsupported:aether-scan".equals((ae)!!.connectability())))
            var ae2: Profile? = Profile.parse("aether://?protocol=masque&scan=turbo&ip=both#t")
            check("aether-known-enums-ready", ((ae2 != null) && (ae2)!!.isConnectable()))
            var ae3: Profile? = Profile.parse("aether://?protocol=masque&opener=warp#t")
            check("aether-unknown-opener", ((ae3 != null) && "unsupported:aether-opener".equals((ae3)!!.connectability())))
            // Log redaction gaps
            var r: String? = Health.redact(("{\"token\":12345,\"private_key\":\"abc\"," + "\"apiKey\":\"xyz\"} sid=abcd1234"))
            check("redact-json-numeric-token", !((r)!!.contains("12345")))
            check("redact-private-key-snake", !((r)!!.contains("abc")))
            check("redact-apikey", !((r)!!.contains("xyz")))
            check("redact-sid", !((r)!!.contains("abcd1234")))
            // Custom config insecure aliases stripped (all spellings)
            var custom: Profile? = Profile()
            (custom)!!.protocol = "custom"
            ((custom)!!.params)!!.put("rawConfig", ((("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{}," + "\"streamSettings\":{\"tlsSettings\":{") + "\"allow_insecure\":true,\"tlsInsecure\":true,") + "\"user_allow_insecure\":true}}}]}"))
            var built: String? = XrayConfig.build(custom, XrayConfig.Options(), true)
            check("custom-insecure-aliases-stripped", ((!((built)!!.contains("allow_insecure")) && !((built)!!.contains("tlsInsecure"))) && !((built)!!.contains("user_allow_insecure"))))
            // Truncated subscription refresh keeps missing owned profiles
            var sub: Subscription? = Subscription()
            (sub)!!.id = "s1"
            (sub)!!.url = "https://example.com/sub"
            var old1: Profile? = Profile.parse(("vless://11111111-2222-3333-4444-" + "555555555555@a.example.com:443?security=tls#old"))
            (old1)!!.subscriptionId = "s1"
            (old1)!!.manual = false
            var fresh1: Profile? = Profile.parse(("vless://22222222-3333-4444-5555-" + "666666666666@b.example.com:443?security=tls#new"))
            var cur: MutableList<Profile?>? = java.util.ArrayList<Profile?>()
            (cur)!!.add(old1)
            var fresh: MutableList<Profile?>? = java.util.ArrayList<Profile?>()
            (fresh)!!.add(fresh1)
            var mr: Subscription.MergeResult? = Subscription.merge(cur, sub, fresh, "", true)
            check("truncated-merge-keeps-missing", ((((mr)!!.profiles)!!.size == 2) && ((mr)!!.removed == 0)))
            var mr2: Subscription.MergeResult? = Subscription.merge(cur, sub, fresh, "", false)
            check("normal-merge-removes-missing", ((mr2)!!.removed == 1))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
