package com.ali.icyng

import java.util.*

open class V233Test {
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
        internal @JvmStatic fun custom(raw: String?): Profile? {
            var p: Profile? = Profile()
            (p)!!.protocol = "custom"
            (p)!!.address = ""
            (p)!!.port = 0
            (p)!!.name = "c"
            ((p)!!.params)!!.put("rawConfig", raw)
            (p)!!.id = (p)!!.computeId()
            return p
        }
        internal @JvmStatic fun buildFails(p: Profile?): Boolean {
            try {
                XrayConfig.build(p, XrayConfig.Options())
                return false
            } catch (e: Exception) {
                return true
            }
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // SSRF inet_aton spellings
            check("ssrf-127.1", !((Subscription.validateUrl("https://127.1/sub"))!!.isEmpty()))
            check("ssrf-octal", !((Subscription.validateUrl("https://0177.0.0.1/sub"))!!.isEmpty()))
            check("ssrf-hex-part", !((Subscription.validateUrl("https://0x7f.0.0.1/sub"))!!.isEmpty()))
            check("ssrf-127.0.1", !((Subscription.validateUrl("https://127.0.1/sub"))!!.isEmpty()))
            check("ssrf-public-quad-ok", (Subscription.validateUrl("https://8.8.8.8/sub"))!!.isEmpty())
            check("ssrf-numeric-subdomain-ok", (Subscription.validateUrl("https://123.example.com/sub"))!!.isEmpty())
            // custom dialerProxy -> plain freedom
            var obs: String? = "\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"address\":\"example.com\",\"port\":443,\"id\":\"11111111-1111-1111-1111-111111111111\",\"encryption\":\"none\"},\"streamSettings\":{\"sockopt\":{\"dialerProxy\":\"direct\"}}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}]"
            check("custom-dialerproxy-freedom-rejected", buildFails(custom((("{" + obs) + "}"))))
            var obs2: String? = "\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"address\":\"example.com\",\"port\":443,\"id\":\"11111111-1111-1111-1111-111111111111\",\"encryption\":\"none\"},\"proxySettings\":{\"tag\":\"direct\"}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}]"
            check("custom-proxysettings-freedom-rejected", buildFails(custom((("{" + obs2) + "}"))))
            var obs3: String? = "\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"address\":\"example.com\",\"port\":443,\"id\":\"11111111-1111-1111-1111-111111111111\",\"encryption\":\"none\"},\"streamSettings\":{\"sockopt\":{\"dialerProxy\":\"missing\"}}}]"
            check("custom-dialerproxy-missing-rejected", buildFails(custom((("{" + obs3) + "}"))))
            // LAN private block + preset direct tun-only
            var v: Profile? = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#x")
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.lanShare = true
            (o)!!.proxyUser = "u"
            (o)!!.proxyPass = "p"
            (o)!!.iranBypass = true
            (o)!!.lanBypass = true
            var `out`: String? = XrayConfig.build(v, o)
            check("lan-private-block", (((`out`)!!.contains("\"geoip:private\"") && (`out`)!!.contains("\"socks-lan\"")) && ((`out`)!!.indexOf("geoip:private") < (`out`)!!.lastIndexOf("\"outboundTag\":\"direct\""))))
            check("preset-direct-tun-only", (`out`)!!.contains("\"inboundTag\":[\"tun-in\"]"))
            // redact
            var red: String? = Health.redact("Cookie: a=1; session=sekret99\nAuthorization: Digest username=\"u\", response=\"deadbeefcafe\" psk=hunter22 auth_str=zz99 hysteria://auth@host ssr://abc123 password=\"two words here\"")
            check("redact-cookie-whole", !((red)!!.contains("sekret99")))
            check("redact-digest", !((red)!!.contains("deadbeefcafe")))
            check("redact-psk", !((red)!!.contains("hunter22")))
            check("redact-auth-str", !((red)!!.contains("zz99")))
            check("redact-hysteria-ssr", (!((red)!!.contains("auth@host")) && !((red)!!.contains("abc123"))))
            check("redact-quoted-password", !((red)!!.contains("two words")))
            // pin without TLS
            var pin: String? = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            var np: Profile? = Profile.parse((("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=none&pinSHA256=" + pin) + "#x"))
            check("pin-without-tls-rejected", "unsupported:pin-without-tls".equals((np)!!.connectability()))
            var tp: Profile? = Profile.parse((("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&pinSHA256=" + pin) + "#x"))
            // Base64 pinSHA256 is an SPKI pin; Xray vless verifies a
            // DER cert pin, so this pin cannot verify here and must
            // be flagged, not silently "ready" (v2.44B).
            check("pin-with-tls-ready", "unsupported:pin-unsupported".equals((tp)!!.connectability()))
            // pin on aether suppresses insecure (engine pin passing
            // remains a known open item, not a silent ready claim
            // change in this chunk)
            var ae: Profile? = Profile()
            (ae)!!.protocol = "aether"
            (ae)!!.address = ""
            (ae)!!.port = 0
            (ae)!!.name = "ae"
            ((ae)!!.params)!!.put("pinSHA256", pin)
            ((ae)!!.params)!!.put("user_allow_insecure", "1")
            (ae)!!.id = (ae)!!.computeId()
            check("aether-pin-suppresses-insecure", !((AetherEngine.buildArgs(ae, "/tmp", "/tmp"))!!.contains("--insecure")))
            // psiphon-only consent flags
            var ps: Profile? = Profile()
            (ps)!!.protocol = "aether"
            ((ps)!!.params)!!.put("protocol", "masque")
            ((ps)!!.params)!!.put("psiphon", "only")
            (ps)!!.address = ""
            (ps)!!.port = 0
            (ps)!!.name = "ps"
            ((ps)!!.params)!!.put("user_allow_insecure", "1")
            (ps)!!.id = (ps)!!.computeId()
            var args: MutableList<String?>? = AetherEngine.buildArgs(ps, "/tmp", "/tmp")
            check("psiphon-only-insecure-flag", (args)!!.contains("--insecure"))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
