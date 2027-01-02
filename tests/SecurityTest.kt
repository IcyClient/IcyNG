package com.ali.icyng

import java.util.Random

/**
 * Security regression tests (synthetic only): parser fuzzing must never
 * crash, HTTPS-only subscriptions, TLS pin never bypassed, unsafe flags,
 * update repo validation. No network, no real configs.
 */
open class SecurityTest {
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
            // HTTPS-only subscription URLs
            check("https sub ok", (Subscription.validateUrl("https://example.com/sub"))!!.isEmpty())
            check("http sub refused", !((Subscription.validateUrl("http://example.com/sub"))!!.isEmpty()))
            check("file sub refused", !((Subscription.validateUrl("file:///etc/passwd"))!!.isEmpty()))
            check("javascript sub refused", !((Subscription.validateUrl("javascript:alert(1)"))!!.isEmpty()))
            check("empty sub refused", !((Subscription.validateUrl(""))!!.isEmpty()))
            check("null sub refused", !((Subscription.validateUrl(null))!!.isEmpty()))
            // Update repo validation (no path traversal / URL injection)
            check("repo ok", Updater.isValidRepo("owner/IcyNG"))
            check("repo traversal refused", !(Updater.isValidRepo("../etc")))
            check("repo url refused", !(Updater.isValidRepo("https://evil.example/x")))
            check("repo empty refused", !(Updater.isValidRepo("")))
            check("repo space refused", !(Updater.isValidRepo("own er/repo")))
            // HY2 pin preserved, allowInsecure never emitted
            var pin: String? = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            var hy: Profile? = Profile.parse(((("hysteria2://auth@example.net:8446?sni=example.net" + "&pinSHA256=") + pin) + "&insecure=1#t"))
            var cfg: String? = XrayConfig.build(hy, XrayConfig.Options())
            check("hy2 pin kept", (cfg)!!.contains((pin)!!))
            check("hy2 no allowInsecure", !((cfg)!!.contains("allowInsecure")))
            // Unsafe classification
            var aether: Profile? = Profile.parse("aether://?protocol=masque&insecure=1#t")
            check("aether insecure flagged", ((aether == null) || ((aether)!!.unsafeReasons())!!.contains("insecure-flag")))
            var plain: Profile? = Profile.parse(("vless://11111111-2222-3333-4444-555555555555" + "@example.com:443?security=none#t"))
            check("vless no-security flagged", ((plain != null) && ((plain)!!.unsafeReasons())!!.contains("no-security")))
            // Deterministic parser fuzz: mutations must never throw
            var seeds: Array<String?>? = arrayOf("vless://11111111-2222-3333-4444-555555555555@example.com:8443?type=ws&security=tls&sni=example.com#t", "hysteria2://auth@example.net:8446?obfs=salamander&sni=example.net#t", "trojan://pass@example.com:443?security=tls#t", "ss://YWVzLTI1Ni1nY206cGFzcw==@example.com:8388#t", "aether://?protocol=masque&region=US#t", "wireguard://cHJpdmF0ZQ==@example.com:51820?publicKey=cHVi#t")
            var rnd: Random? = Random(42)
            var crashes: Int = 0
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 4000)) {
                var s: String? = (seeds)!![(rnd)!!.nextInt((seeds)!!.size)]
                var sb: StringBuilder? = StringBuilder(s)
                var mutations: Int = (1 + (rnd)!!.nextInt(6))
                var m____loop2: Int = 0
                __loop2@ while (((m____loop2 < mutations) && ((sb)!!.length > 0))) {
                    var pos: Int = (rnd)!!.nextInt((sb)!!.length)
                    when ((rnd)!!.nextInt(3)) {
                        0 -> {
                            (sb)!!.setCharAt(pos, ((rnd)!!.nextInt(128)).toChar())
                        }
                        1 -> {
                            (sb)!!.deleteCharAt(pos)
                        }
                        else -> {
                            (sb)!!.insert(pos, ((rnd)!!.nextInt(128)).toChar())
                        }
                    }
                    m____loop2++
                }
                try {
                    var p: Profile? = Profile.parse((sb)!!.toString())
                    if ((p != null)) {
                        (p)!!.unsafeReasons()
                        (p)!!.badge()
                        XrayConfig.build(p, XrayConfig.Options())
                    }
                    Profile.parseImport((sb)!!.toString())
                    Profile.decodeSubscription((sb)!!.toString())
                } catch (controlled: IllegalArgumentException) {
                } catch (t: Throwable) {
                    // Designed rejection of malformed input; callers catch it.
                    crashes++
                    if ((crashes <= 3)) {
                        (System.out)!!.println(("fuzz crash: " + t))
                    }
                }
                i____loop1++
            }
            check("parser fuzz 4000 no crash", (crashes == 0))
            // Oversized / hostile inputs bounded
            var big: StringBuilder? = StringBuilder("vless://")
            var i____loop3: Int = 0
            __loop3@ while ((i____loop3 < 200000)) {
                (big)!!.append('a')
                i____loop3++
            }
            var bigOk: Boolean = true
            try {
                Profile.parse((big)!!.toString())
                var many: MutableList<Profile?>? = Profile.parseImport((big)!!.toString())
                bigOk = ((many)!!.size <= (Subscription.MAX_PROFILES_PER_SUB + 1000))
            } catch (t: Throwable) {
                bigOk = false
            }
            check("oversized input bounded", bigOk)
            // JSON parser fuzz
            var jsonCrashes: Int = 0
            var jsonSeeds: Array<String?>? = arrayOf("{\"a\":[1,2,{\"b\":\"c\"}]}", "[true,null,1.5]", "{\"x\":\"\\u0041\"}")
            var i____loop4: Int = 0
            __loop4@ while ((i____loop4 < 2000)) {
                var sb: StringBuilder? = StringBuilder((jsonSeeds)!![(rnd)!!.nextInt((jsonSeeds)!!.size)])
                var m____loop5: Int = 0
                __loop5@ while (((m____loop5 < 4) && ((sb)!!.length > 0))) {
                    (sb)!!.setCharAt((rnd)!!.nextInt((sb)!!.length), ((rnd)!!.nextInt(128)).toChar())
                    m____loop5++
                }
                try {
                    MiniJson.parse((sb)!!.toString())
                } catch (controlled: IllegalArgumentException) {
                } catch (t: Throwable) {
                    /* designed */
                    jsonCrashes++
                }
                i____loop4++
            }
            check("json fuzz 2000 no crash", (jsonCrashes == 0))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
