package com.ali.icyng

import java.util.*

open class V232Test {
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
        @JvmStatic fun main(a: Array<String?>?) {
            // SSRF expanded IPv6 + 0/8
            check("ssrf-expanded-loopback", !((Subscription.validateUrl("https://[0:0:0:0:0:0:0:1]/sub"))!!.isEmpty()))
            check("ssrf-expanded-mapped", !((Subscription.validateUrl("https://[0:0:0:0:0:ffff:7f00:0001]/sub"))!!.isEmpty()))
            check("ssrf-zero8", !((Subscription.validateUrl("https://0.0.0.1/sub"))!!.isEmpty()))
            check("ssrf-public-ok", (Subscription.validateUrl("https://example.com/sub"))!!.isEmpty())
            check("private-expanded-ula", Routing.isPrivateIp("fd00:0:0:0:0:0:0:1"))
            check("private-public-v6", !(Routing.isPrivateIp("2606:4700:4700:0:0:0:0:1111")))
            // routing validate + widening
            var r: Routing.Rule? = Routing.Rule()
            (r)!!.action = "proxy"
            ((r)!!.ips)!!.add("10.0.0.0/33")
            check("rule-bad-prefix", !((Routing.validate(r))!!.isEmpty()))
            var r2: Routing.Rule? = Routing.Rule()
            (r2)!!.action = "proxy"
            ((r2)!!.ips)!!.add("1ffff::/64")
            check("rule-bad-v6group", !((Routing.validate(r2))!!.isEmpty()))
            var m: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (m)!!.put("action", "blok")
            (m)!!.put("domains", java.util.Arrays.asList("example.com"))
            (m)!!.put("enabled", true)
            check("rule-typo-action-disabled", !((Routing.Rule.fromMap(m))!!.enabled))
            var m2: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (m2)!!.put("action", "direct")
            (m2)!!.put("domains", java.util.Arrays.asList("example.com"))
            var big: CharArray? = CharArray(200)
            Arrays.fill(big, '1')
            (m2)!!.put("ports", String((big)!!))
            (m2)!!.put("enabled", true)
            check("rule-oversized-ports-disabled", !((Routing.Rule.fromMap(m2))!!.enabled))
            var m3: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (m3)!!.put("action", "direct")
            (m3)!!.put("domains", java.util.Arrays.asList("example.com"))
            (m3)!!.put("network", "sctp")
            (m3)!!.put("enabled", true)
            check("rule-bad-network-disabled", !((Routing.Rule.fromMap(m3))!!.enabled))
            // redact
            var red: String? = Health.redact("Authorization: Basic dXNlcjpwYXNz Cookie: session=abc123 psiphon://secret@host")
            check("redact-basic", !((red)!!.contains("dXNlcjpwYXNz")))
            check("redact-cookie", !((red)!!.contains("abc123")))
            check("redact-psiphon", !((red)!!.contains("secret@host")))
            // custom DNS tag + upstream first
            var obs: String? = "\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"example.com\",\"port\":443,\"id\":\"11111111-1111-1111-1111-111111111111\",\"encryption\":\"none\"}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}]"
            var `out`: String? = XrayConfig.build(custom((("{" + obs) + ",\"dns\":{\"tag\":\"my-dns\",\"servers\":[\"1.1.1.1\"]},\"routing\":{\"rules\":[{\"type\":\"field\",\"inboundTag\":[\"dns-in\"],\"domain\":[\"domain:ir\"],\"outboundTag\":\"direct\"}]}}")), XrayConfig.Options())
            check("dns-tag-normalized", ((`out`)!!.contains("\"tag\":\"dns-in\"") && !((`out`)!!.contains("my-dns"))))
            // Reaudit: the untagged custom proxy outbound is
            // renamed icyng-proxy (never the ambiguous "proxy"),
            // dns-in -> icyng-proxy is the FIRST routing rule
            // (ahead of the user's domain:ir direct rule), and
            // port-53 traffic goes to dns-out, which hijacks
            // only A/AAAA (qType "1,28") and returns rCode 5
            // for every other qType.
            check("dns-upstream-first", ((((`out`)!!.indexOf("\"inboundTag\":[\"dns-in\"]") >= 0) && ((`out`)!!.indexOf("\"outboundTag\":\"icyng-proxy\"") > (`out`)!!.indexOf("\"inboundTag\":[\"dns-in\"]"))) && ((`out`)!!.indexOf("\"outboundTag\":\"icyng-proxy\"") < (`out`)!!.indexOf("domain:ir"))) && !((`out`)!!.contains("\"outboundTag\":\"proxy\"")) && (`out`)!!.contains("\"port\":\"53\",\"outboundTag\":\"dns-out\"") && ((`out`)!!.indexOf("\"outboundTag\":\"dns-out\"") < (`out`)!!.indexOf("domain:ir")) && (`out`)!!.contains("\"action\":\"hijack\",\"qType\":\"1,28\"") && (`out`)!!.contains("\"action\":\"return\",\"rCode\":5"))
            // remoteDNS host:port rejected (WG)
            var wg: Profile? = Profile()
            (wg)!!.protocol = "wireguard"
            (wg)!!.address = "example.com"
            (wg)!!.port = 51820
            (wg)!!.name = "wg"
            (wg)!!.credential = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            ((wg)!!.params)!!.put("publicKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            ((wg)!!.params)!!.put("address", "10.0.0.2/32")
            ((wg)!!.params)!!.put("dns", "dns.example.com:53,9.9.9.9")
            var wgOut: String? = XrayConfig.build(wg, XrayConfig.Options())
            check("remotedns-hostport-rejected", (!((wgOut)!!.contains("dns.example.com")) && (wgOut)!!.contains("9.9.9.9")))
            // detour missing tag broken
            var imp: MutableList<Profile?>? = Profile.parseJsonImport("{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"a\",\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":443,\"users\":[{\"id\":\"11111111-1111-1111-1111-111111111111\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"sockopt\":{\"dialerProxy\":\"missing\"}}}]}")
            check("detour-missing-broken", (((imp)!!.size == 1) && !((((imp)!!.`get`(0))!!.`param`("detour_broken"))!!.isEmpty())))
            // freeAlsoIn identity stable
            var p: Profile? = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443#x")
            var id1: String? = (p)!!.id
            ((p)!!.params)!!.put("freeAlsoIn", "Src")
            check("freealsoin-id-stable", ((p)!!.computeId())!!.equals(id1))
            // invalid explicit ports
            check("http-bad-port", (Profile.parse("http://user:pass@example.com:abc") == null))
            check("http-zero-port", (Profile.parse("http://user:pass@example.com:0") == null))
            check("socks-bad-port", (Profile.parse("socks://example.com:99999") == null))
            check("masque-bad-port", (Profile.parse("masque://example.com:99999") == null))
            check("http-default-port", (Profile.parse("httpproxy://example.com") != null))
            // vmess legacy overflow port
            var legacy: String? = "{\"add\":\"example.com\",\"port\":4294967739,\"id\":\"11111111-1111-1111-1111-111111111111\",\"ps\":\"x\"}"
            var b64: String? = (Base64.getEncoder())!!.encodeToString((legacy)!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8))
            check("vmess-overflow-port", (Profile.parse(("vmess://" + b64)) == null))
            // subFromMap sanitize
            var sm: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (sm)!!.put("url", "https://example.com/sub")
            (sm)!!.put("title", "ok‮evil")
            (sm)!!.put("supportUrl", "https://127.0.0.1/x")
            var s: Subscription? = StoreData.subFromMap(sm)
            check("sub-title-sanitized", !(((s)!!.title)!!.contains("‮")))
            check("sub-support-private-rejected", ((s)!!.supportUrl)!!.isEmpty())
            (System.out)!!.println((((("V232: " + passed) + " PASS, ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
