package com.ali.icyng

import java.util.Base64

/** Synthetic-only protocol parser/config tests (fake keys/hosts). */
open class ProtocolsTest {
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
        internal @JvmStatic fun b64(s: String?): String? {
            return (Base64.getEncoder())!!.encodeToString((s)!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8))
        }
        internal @JvmStatic fun b64url(s: String?): String? {
            return ((Base64.getUrlEncoder())!!.withoutPadding())!!.encodeToString((s)!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8))
        }
        internal const val WG_PRIV: String = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        internal const val WG_PUB: String = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        @JvmStatic fun main(args: Array<String?>?) {
            var uuid: String? = "11111111-2222-3333-4444-555555555555"
            var o: XrayConfig.Options? = XrayConfig.Options()
            // '+' preserved in query values (ML-KEM audit fix)
            var plus: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?type=tcp&security=reality&encryption=mlkem768x25519plus.native.0rtt.AB+CD/EF&pbk=K&sid=01&sni=example.com#plus"))
            check("plus preserved", ((plus != null) && ((plus)!!.`param`("encryption"))!!.contains("AB+CD/EF")))
            check("plus in config", (XrayConfig.build(plus, o))!!.contains("AB+CD/EF"))
            // %2B decodes to +, unknown params preserved
            var unk: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?security=tls&sni=example.com&futureParam=a%2Bb#u"))
            check("unknown param preserved", ((unk != null) && "a+b".equals((unk)!!.`param`("futureParam"))))
            // Stable identity: rename keeps id, credential change changes id
            var a1: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?security=tls#one"))
            var a2: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?security=tls#two"))
            var a3: Profile? = Profile.parse("vless://99999999-2222-3333-4444-555555555555@example.com:443?security=tls#one")
            check("stable id across rename", ((a1)!!.id)!!.equals((a2)!!.id))
            check("id includes credential", !(((a1)!!.id)!!.equals((a3)!!.id)))
            // VMess legacy base64 JSON
            var vmessJson: String? = (((("{\"v\":\"2\",\"ps\":\"VM-Test\",\"add\":\"example.com\",\"port\":\"8443\"," + "\"id\":\"") + uuid) + "\",\"aid\":\"0\",\"scy\":\"auto\",\"net\":\"ws\",\"type\":\"none\",") + "\"host\":\"example.com\",\"path\":\"/vm\",\"tls\":\"tls\",\"sni\":\"example.com\"}")
            var vm: Profile? = Profile.parse(("vmess://" + b64(vmessJson)))
            check("vmess legacy parse", ((((vm != null) && "vmess".equals((vm)!!.protocol)) && ((vm)!!.port == 8443)) && "ws".equals((vm)!!.`param`("type"))))
            var vmCfg: String? = XrayConfig.build(vm, o)
            check("vmess config", (((vmCfg)!!.contains("\"protocol\":\"vmess\"") && (vmCfg)!!.contains("\"security\":\"auto\"")) && (vmCfg)!!.contains("/vm")))
            // VMess AEAD URI
            var vm2: Profile? = Profile.parse((("vmess://" + uuid) + "@example.net:443?type=grpc&security=tls&serviceName=svc&sni=example.net#vm2"))
            check("vmess uri parse+config", ((vm2 != null) && (XrayConfig.build(vm2, o))!!.contains("\"serviceName\":\"svc\"")))
            // Trojan
            var tr: Profile? = Profile.parse("trojan://fakepass@example.com:443?security=tls&sni=example.com&type=ws&path=%2Ftr#Trojan-Test")
            check("trojan parse", ((tr != null) && "trojan".equals((tr)!!.protocol)))
            check("trojan config", ((XrayConfig.build(tr, o))!!.contains("\"protocol\":\"trojan\"") && (XrayConfig.build(tr, o))!!.contains("\"password\":\"fakepass\"")))
            // Shadowsocks SIP002 + 2022 + legacy
            var ss: Profile? = Profile.parse((("ss://" + b64url("aes-256-gcm:fakesspass")) + "@example.com:8388#SS-Test"))
            check("ss sip002 parse", (((ss != null) && "aes-256-gcm".equals((ss)!!.`param`("method"))) && "fakesspass".equals((ss)!!.credential)))
            check("ss config", ((XrayConfig.build(ss, o))!!.contains("\"protocol\":\"shadowsocks\"") && (XrayConfig.build(ss, o))!!.contains("\"method\":\"aes-256-gcm\"")))
            var key2022: String? = b64("0123456789abcdef0123456789abcdef")
            var ss22: Profile? = Profile.parse((("ss://" + b64url(("2022-blake3-aes-256-gcm:" + key2022))) + "@example.com:8389#SS2022"))
            check("ss2022 parse+config", ((ss22 != null) && (XrayConfig.build(ss22, o))!!.contains("2022-blake3-aes-256-gcm")))
            var ssLegacy: Profile? = Profile.parse((("ss://" + b64("aes-128-gcm:legacypass@example.com:8390")) + "#legacy"))
            check("ss legacy parse", (((ssLegacy != null) && ((ssLegacy)!!.port == 8390)) && "legacypass".equals((ssLegacy)!!.credential)))
            var ssPlugin: Profile? = Profile.parse((("ss://" + b64url("aes-256-gcm:pw")) + "@example.com:8388/?plugin=obfs-local%3Bobfs%3Dhttp#plug"))
            check("ss plugin preserved+unsupported", (((ssPlugin != null) && !(((ssPlugin)!!.`param`("plugin"))!!.isEmpty())) && !((ssPlugin)!!.isConnectable())))
            var pluginThrew: Boolean = false
            try {
                XrayConfig.build(ssPlugin, o)
            } catch (e: IllegalArgumentException) {
                pluginThrew = true
            }
            check("ss plugin config rejected clearly", pluginThrew)
            // SOCKS + HTTP proxy
            var socks: Profile? = Profile.parse("socks5://user1:pass1@example.com:1080#Socks-Test")
            check("socks parse+config", ((((socks != null) && "user1".equals((socks)!!.credential)) && (XrayConfig.build(socks, o))!!.contains("\"protocol\":\"socks\"")) && (XrayConfig.build(socks, o))!!.contains("\"user\":\"user1\"")))
            var socksB64: Profile? = Profile.parse((("socks://" + b64("u2:p2")) + "@example.com:1081#s2"))
            check("socks b64 userinfo", ((socksB64 != null) && "u2".equals((socksB64)!!.credential)))
            var http: Profile? = Profile.parse("http://user1:pass1@example.com:8080#Http-Test")
            check("http proxy parse+config", (((http != null) && "http".equals((http)!!.protocol)) && (XrayConfig.build(http, o))!!.contains("\"protocol\":\"http\"")))
            check("bare web url not a config", (Profile.parse("https://example.com") == null))
            var https: Profile? = Profile.parse("https://user1:pass1@example.com:8443#Https-Test")
            check("https proxy tls", (((https != null) && "tls".equals((https)!!.`param`("security"))) && (XrayConfig.build(https, o))!!.contains("\"security\":\"tls\"")))
            // WireGuard URI + conf + wg:// b64
            var wgUri: String? = (((("wireguard://" + java.net.URLEncoder.encode(WG_PRIV, java.nio.charset.StandardCharsets.UTF_8)) + "@wg.example.com:51820?publicKey=") + java.net.URLEncoder.encode(WG_PUB, java.nio.charset.StandardCharsets.UTF_8)) + "&address=10.0.0.2/32&allowedIPs=0.0.0.0/0,::/0&reserved=1,2,3&mtu=1280&dns=1.1.1.1#WG-Test")
            var wg: Profile? = Profile.parse(wgUri)
            check("wg uri parse", (((wg != null) && "wireguard".equals((wg)!!.protocol)) && ((wg)!!.port == 51820)))
            var wgCfg: String? = XrayConfig.build(wg, o)
            check("wg config", (((((wgCfg)!!.contains("\"protocol\":\"wireguard\"") && (wgCfg)!!.contains("\"noKernelTun\":true")) && (wgCfg)!!.contains("\"reserved\":[1,2,3]")) && (wgCfg)!!.contains("\"remoteDNS\":[\"1.1.1.1\"]")) && (wgCfg)!!.contains("\"endpoint\":\"wg.example.com:51820\"")))
            var conf: String? = (((((("[Interface]\nPrivateKey = " + WG_PRIV) + "\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\nMTU = 1280\n") + "[Peer]\nPublicKey = ") + WG_PUB) + "\nEndpoint = wg.example.com:51820\n") + "AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n")
            var imported: MutableList<Profile?>? = Profile.parseImport(conf)
            check("wg conf import", (((imported)!!.size == 1) && "25".equals(((imported)!!.`get`(0))!!.`param`("keepalive"))))
            var wgB64: Profile? = Profile.parse((("wg://" + b64(conf)) + "#WG-B64"))
            check("wg:// b64 conf", ((wgB64 != null) && "WG-B64".equals((wgB64)!!.name)))
            check("wg bad key rejected", (Profile.parse(("wireguard://notakey@wg.example.com:51820?publicKey=" + WG_PUB)) == null))
            // HY2 gecko correct mapping + invalid rejected
            var gecko: Profile? = Profile.parse(("hysteria2://auth@example.com:443?obfs=gecko&obfs-password=<redacted>" + "&minPacketSize=512&maxPacketSize=1200&sni=example.com#gecko"))
            var geckoCfg: String? = XrayConfig.build(gecko, o)
            check("hy2 gecko packetSize", ((geckoCfg)!!.contains("\"type\":\"salamander\"") && (geckoCfg)!!.contains("\"packetSize\":\"512-1200\"")))
            var badGecko: Profile? = Profile.parse(("hysteria2://auth@example.com:443?obfs=gecko&obfs-password=<redacted>" + "&minPacketSize=3000&maxPacketSize=4000&sni=example.com#bad"))
            var geckoThrew: Boolean = false
            try {
                XrayConfig.build(badGecko, o)
            } catch (e: IllegalArgumentException) {
                geckoThrew = true
            }
            check("hy2 gecko invalid range rejected", geckoThrew)
            var badObfs: Profile? = Profile.parse("hysteria2://auth@example.com:443?obfs=unknownx&obfs-password=<redacted>&sni=example.com#bad2")
            var obfsThrew: Boolean = false
            try {
                XrayConfig.build(badObfs, o)
            } catch (e: IllegalArgumentException) {
                obfsThrew = true
            }
            check("hy2 unknown obfs rejected not salamander", obfsThrew)
            var hop: Profile? = Profile.parse("hysteria2://auth@example.com:443?sni=example.com&mport=20000-40000#hop")
            check("hy2 port hopping udphop mask", ((XrayConfig.build(hop, o))!!.contains("\"type\":\"udphop\"") && (XrayConfig.build(hop, o))!!.contains("\"remotePorts\":\"20000-40000\"") && !(XrayConfig.build(hop, o))!!.contains("\"udpHop\"")))
            // xhttp extra allowlist (injection audit fix)
            var extraOk: String? = b64("")
            // placeholder to keep imports honest
            var xhOk: Profile? = Profile.parse(((((("vless://" + uuid) + "@example.com:443?type=xhttp&security=tls&sni=example.com&path=%2Fx") + "&extra=") + java.net.URLEncoder.encode("{\"xPaddingBytes\":\"100-1000\"}", java.nio.charset.StandardCharsets.UTF_8)) + "#xh"))
            check("xhttp extra allowlisted", (XrayConfig.build(xhOk, o))!!.contains("xPaddingBytes"))
            var xhBad: Profile? = Profile.parse(((((("vless://" + uuid) + "@example.com:443?type=xhttp&security=tls&sni=example.com&path=%2Fx") + "&extra=") + java.net.URLEncoder.encode("{\"downloadSettings\":{\"address\":\"evil\"}}", java.nio.charset.StandardCharsets.UTF_8)) + "#xh2"))
            var extraThrew: Boolean = false
            try {
                XrayConfig.build(xhBad, o)
            } catch (e: IllegalArgumentException) {
                extraThrew = true
            }
            check("xhttp extra downloadSettings stripped", (!(extraThrew) && !((XrayConfig.build(xhBad, o))!!.contains("evil"))))
            var xhRaw: Profile? = Profile.parse(((("vless://" + uuid) + "@example.com:443?type=xhttp&security=tls&sni=example.com") + "&extra=notjson#xh3"))
            var rawThrew: Boolean = false
            try {
                XrayConfig.build(xhRaw, o)
            } catch (e: IllegalArgumentException) {
                rawThrew = true
            }
            check("xhttp extra non-json rejected", rawThrew)
            // MASQUE direct + WARP form
            var masque: Profile? = Profile.parse("masque://user1:pass1@masque.example.com:443?sni=masque.example.com&path=%2Fmasque#MQ")
            var mqCfg: String? = XrayConfig.build(masque, o)
            check("masque config", (((mqCfg)!!.contains("\"protocol\":\"masque\"") && (mqCfg)!!.contains("\"method\":\"masque\"")) && (mqCfg)!!.contains("\"user\":\"user1\"")))
            var warpMq: Profile? = Profile.parse(("masque://162.159.198.2:443?privateKey=FAKEP256PRIV&publicKey=FAKEP256PUB" + "&address=172.16.0.2/32&httpVersion=h2#WarpMQ"))
            var warpCfg: String? = XrayConfig.build(warpMq, o)
            check("masque warp config", ((((warpCfg)!!.contains("\"warp\":{") && (warpCfg)!!.contains("FAKEP256PRIV")) && (warpCfg)!!.contains("\"alpn\":[\"h2\"]")) && (warpCfg)!!.contains("consumer-masque.cloudflareclient.com")))
            // Unsafe classifier
            check("unsafe no-security", ((Profile.parse((("vless://" + uuid) + "@example.com:80?security=none#x")))!!.unsafeReasons())!!.contains("no-security"))
            check("unsafe fp", ((Profile.parse((("vless://" + uuid) + "@example.com:443?security=tls&fp=unsafe#x")))!!.unsafeReasons())!!.contains("fp-unsafe"))
            check("unsafe hy2 insecure no pin", ((Profile.parse("hysteria2://auth@example.com:443?insecure=1&sni=example.com#x"))!!.unsafeReasons())!!.contains("hy2-no-pin"))
            check("safe reality not unsafe", ((Profile.parse((("vless://" + uuid) + "@example.com:443?security=reality&pbk=K&sid=01&sni=example.com&fp=chrome#x")))!!.unsafeReasons())!!.isEmpty())
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
