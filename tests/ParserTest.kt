package com.ali.icyng

import java.util.Base64

/** Synthetic-only tests (fake UUIDs/hosts). No real config, no server contact. */
open class ParserTest {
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
            var uuid: String? = "11111111-2222-3333-4444-555555555555"
            // 1) VLESS WS + TLS
            var ws: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:8443?type=ws&security=tls&sni=example.com&host=example.com&path=%2Fws-path&fp=chrome#WS-Test"))
            check("ws parse", (((ws != null) && ((ws)!!.port == 8443)) && "ws".equals((ws)!!.`param`("type"))))
            var wsCfg: String? = XrayConfig.build(ws, XrayConfig.Options())
            check("ws config", (((wsCfg)!!.contains("\"network\":\"ws\"") && (wsCfg)!!.contains("/ws-path")) && (wsCfg)!!.contains("\"serverName\":\"example.com\"")))
            // 2) VLESS RAW + REALITY + Vision + ML-KEM encryption
            var enc: String? = "mlkem768x25519plus.native.0rtt.FAKEPUBLICKEYFORTESTONLY1234567890abcd"
            var max: Profile? = Profile.parse((((("vless://" + uuid) + "@example.net:8444?type=tcp&security=reality&flow=xtls-rprx-vision&encryption=") + enc) + "&sni=www.example.org&fp=chrome&pbk=FAKEPBK123&sid=abcd1234&spx=%2F#MAX-Test"))
            check("max parse", ((max != null) && ((max)!!.`param`("encryption"))!!.startsWith("mlkem768")))
            var maxCfg: String? = XrayConfig.build(max, XrayConfig.Options())
            check("max config mlkem+vision+reality", (((((maxCfg)!!.contains((enc)!!) && (maxCfg)!!.contains("xtls-rprx-vision")) && (maxCfg)!!.contains("\"password\":\"FAKEPBK123\"")) && (maxCfg)!!.contains("\"shortId\":\"abcd1234\"")) && (maxCfg)!!.contains("\"network\":\"raw\"")))
            // 3) VLESS XHTTP + REALITY
            var xh: Profile? = Profile.parse((("vless://" + uuid) + "@example.net:8445?type=xhttp&security=reality&sni=www.example.org&fp=chrome&pbk=FAKEPBK456&sid=1234abcd&spx=%2F&path=%2Fxh&mode=auto#XHTTP-Test"))
            check("xhttp parse", ((xh != null) && "xhttp".equals((xh)!!.`param`("type"))))
            var xhCfg: String? = XrayConfig.build(xh, XrayConfig.Options())
            check("xhttp config", (((xhCfg)!!.contains("\"network\":\"xhttp\"") && (xhCfg)!!.contains("\"mode\":\"auto\"")) && (xhCfg)!!.contains("/xh")))
            // 4) Hysteria2 + Salamander + pinSHA256
            var pin: String? = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            var hy: Profile? = Profile.parse((("hysteria2://fakeauthpass@example.net:8446?obfs=salamander&obfs-password=fakeobfspass&sni=example.net&pinSHA256=" + pin) + "&insecure=1#HY2-Test"))
            check("hy2 parse", (((hy != null) && "hysteria2".equals((hy)!!.protocol)) && (pin)!!.equals((hy)!!.`param`("pinSHA256"))))
            var hyCfg: String? = XrayConfig.build(hy, XrayConfig.Options())
            check("hy2 config salamander+pin", (((((hyCfg)!!.contains("\"protocol\":\"hysteria\"") && (hyCfg)!!.contains("\"type\":\"salamander\"")) && (hyCfg)!!.contains("fakeobfspass")) && (hyCfg)!!.contains(((("\"pinnedPeerCertSha256\":\"" + pin) + "\""))!!)) && !((hyCfg)!!.contains("allowInsecure"))))
            // hy2:// alias
            check("hy2 alias", (Profile.parse("hy2://auth@example.com:443?sni=example.com#x") != null))
            // Subscription base64 decode
            var sub: String? = (Base64.getEncoder())!!.encodeToString(((((("vless://" + uuid) + "@example.com:443?type=ws&security=tls#one\n") + "hysteria2://auth@example.com:8443?sni=example.com#two\n")))!!.toByteArray(java.nio.charset.Charset.defaultCharset()))
            var many: MutableList<Profile?>? = Profile.parseMany(Profile.decodeSubscription(sub))
            check("subscription b64", ((many)!!.size == 2))
            // TUN + DNS + IPv6 in full config, absent in probe
            check("tun+dns routing", (((wsCfg)!!.contains("\"protocol\":\"tun\"") && (wsCfg)!!.contains("\"port\":\"53\"")) && (wsCfg)!!.contains("dns-out")))
            check("probe has no tun", !((XrayConfig.buildProbe(ws, XrayConfig.Options()))!!.contains("\"protocol\":\"tun\"")))
            // Bad links rejected
            check("bad link rejected", ((Profile.parse("https://example.com") == null) && (Profile.parse("vless://nohost") == null)))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
