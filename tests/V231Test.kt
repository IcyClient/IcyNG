package com.ali.icyng

import java.util.*

open class V231Test {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(name: String?, c: Boolean) {
            if (c) {
                passed++
                (System.out)!!.println(("PASS " + name))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + name))
            }
        }
        internal @JvmStatic fun prof(proto: String?, addr: String?, port: Int): Profile? {
            var p: Profile? = Profile()
            (p)!!.protocol = proto
            (p)!!.address = addr
            (p)!!.port = port
            (p)!!.name = proto
            (p)!!.id = (p)!!.computeId()
            return p
        }
        internal @JvmStatic fun custom(raw: String?): Profile? {
            var p: Profile? = prof("custom", "", 0)
            ((p)!!.params)!!.put("rawConfig", raw)
            return p
        }
        internal @JvmStatic fun throwsBuild(p: Profile?): Boolean {
            try {
                XrayConfig.build(p, XrayConfig.Options())
                return false
            } catch (e: IllegalArgumentException) {
                return true
            }
        }
        internal const val OBS: String = ((((("\"outbounds\":[" + "{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{") + "\"address\":\"example.com\",\"port\":443,") + "\"id\":\"11111111-1111-1111-1111-111111111111\",") + "\"encryption\":\"none\"}},") + "{\"tag\":\"direct\",\"protocol\":\"freedom\"}]")
        @JvmStatic fun main(args: Array<String?>?) {
            // 1. balancer fallbackTag -> freedom rejected
            check("fallback-direct-rejected", throwsBuild(custom((((("{" + OBS) + ",\"routing\":{\"balancers\":[{\"tag\":\"pool\",") + "\"selector\":[\"proxy\"],\"fallbackTag\":\"direct\"}],") + "\"rules\":[{\"type\":\"field\",\"balancerTag\":\"pool\"}]}}"))))
            // 2. four /2 split CIDR rejected
            var rules: StringBuilder? = StringBuilder()
            __loop1@ for (cidr in arrayOf("0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2")) {
                if (((rules)!!.length > 0)) {
                    (rules)!!.append(",")
                }
                (((rules)!!.append("{\"type\":\"field\",\"ip\":[\""))!!.append(cidr))!!.append("\"],\"outboundTag\":\"direct\"}")
            }
            check("split-cidr-2-rejected", throwsBuild(custom((((("{" + OBS) + ",\"routing\":{\"rules\":[") + rules) + "]}}"))))
            // scoped CIDR still allowed
            check("scoped-cidr-allowed", !(throwsBuild(custom(((("{" + OBS) + ",\"routing\":{\"rules\":[{\"type\":\"field\",") + "\"ip\":[\"10.0.0.0/8\"],\"outboundTag\":\"direct\"}]}}")))))
            // 3. global matcher values
            check("localport-all-rejected", throwsBuild(custom(((("{" + OBS) + ",\"routing\":{\"rules\":[{\"type\":\"field\",") + "\"localPort\":\"1-65535\",\"outboundTag\":\"direct\"}]}}"))))
            check("localip-all-rejected", throwsBuild(custom(((("{" + OBS) + ",\"routing\":{\"rules\":[{\"type\":\"field\",") + "\"localIP\":[\"0.0.0.0/0\"],\"outboundTag\":\"direct\"}]}}"))))
            check("web-protocols-rejected", throwsBuild(custom((((("{" + OBS) + ",\"routing\":{\"rules\":[{\"type\":\"field\",") + "\"protocol\":[\"http\",\"tls\",\"quic\"],") + "\"outboundTag\":\"direct\"}]}}"))))
            check("scoped-localport-allowed", !(throwsBuild(custom(((("{" + OBS) + ",\"routing\":{\"rules\":[{\"type\":\"field\",") + "\"localPort\":\"12345\",\"outboundTag\":\"direct\"}]}}")))))
            // 4. custom DNS upstream rule is first, before iran direct
            var `out`: String? = XrayConfig.build(custom((("{" + OBS) + "}")), XrayConfig.Options())
            var dnsAt: Int = (`out`)!!.indexOf("dns-in")
            var iranAt: Int = (`out`)!!.indexOf("geoip:ir")
            check("custom-dns-upstream-first", ((dnsAt >= 0) && (((iranAt < 0) || (dnsAt < iranAt)))))
            // 5. balancer excludes custom + detour applied
            var main: Profile? = prof("vless", "example.com", 443)
            (main)!!.credential = "11111111-1111-1111-1111-111111111111"
            var cust: Profile? = custom((("{" + OBS) + "}"))
            (cust)!!.id = "cust1"
            var bo: XrayConfig.Options? = XrayConfig.Options()
            (bo)!!.balancerStrategy = "leastPing"
            (bo)!!.pool = java.util.Arrays.asList(main, cust)
            var bout: String? = XrayConfig.build(main, bo)
            check("balancer-excludes-custom", !((bout)!!.contains("proxy-1")))
            var det: Profile? = prof("vless", "example.com", 443)
            (det)!!.credential = (main)!!.credential
            ((det)!!.params)!!.put("detour_protocol", "socks")
            ((det)!!.params)!!.put("detour_address", "hop.example.com")
            ((det)!!.params)!!.put("detour_port", "1080")
            (det)!!.id = (det)!!.computeId()
            var bo2: XrayConfig.Options? = XrayConfig.Options()
            (bo2)!!.balancerStrategy = "leastPing"
            var other: Profile? = prof("vless", "other.example.com", 443)
            (other)!!.credential = (main)!!.credential
            (bo2)!!.pool = java.util.Arrays.asList(det, other)
            var bout2: String? = XrayConfig.build(det, bo2)
            check("balancer-detour-applied", ((bout2)!!.contains("hop.example.com") && (bout2)!!.contains("dialerProxy")))
            // 6. WG second peer from .conf
            var wgPriv: String? = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            var conf: String? = (((((((((("[Interface]\nPrivateKey=" + wgPriv) + "\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=") + wgPriv) + "\nEndpoint=one.example.com:51820\nAllowedIPs=0.0.0.0/0\n") + "[Peer]\nPublicKey=") + wgPriv) + "\nEndpoint=two.example.com:51820\nAllowedIPs=10.2.0.0/24\n") + "PresharedKey=") + wgPriv) + "\nPersistentKeepalive=25\n")
            var wg: MutableList<Profile?>? = Profile.parseImport(conf)
            var wgOut: String? = (if ((wg)!!.isEmpty()) "" else XrayConfig.build((wg)!!.`get`(0), XrayConfig.Options()))
            check("wg-second-peer", (((wgOut)!!.contains("two.example.com") && (wgOut)!!.contains("10.2.0.0/24")) && (wgOut)!!.contains("\"keepAlive\":25")))
            // 7. aether addrless round-trip + unknown protocol
            var d: StoreData.Data? = StoreData.Data()
            ((d)!!.profiles)!!.addAll((Profile.parseImport("aether://?protocol=masque#AE"))!!)
            ((d)!!.profiles)!!.addAll((Profile.parseImport("aether://?protocol=masque&psiphon=only&psiphon_region=DE#P"))!!)
            var back: StoreData.Data? = StoreData.decode(StoreData.encode(d))
            check("addrless-roundtrip", ((((back)!!.profiles)!!.size == 2) && ((back)!!.droppedRecords == 0)))
            var evil: Profile? = prof("evilproto", "example.com", 443)
            check("unknown-protocol-unsupported", "unsupported:protocol".equals((evil)!!.connectability()))
            // 8. SSRF localhost. / hex
            check("localhost-dot-rejected", !("".equals(Subscription.validateUrl("https://localhost./sub"))))
            check("sub-localhost-dot-rejected", !("".equals(Subscription.validateUrl("https://a.localhost./sub"))))
            check("hex-ip-rejected", !("".equals(Subscription.validateUrl("https://0x7f000001/sub"))))
            check("public-url-ok", "".equals(Subscription.validateUrl("https://example.com/sub")))
            // 9. caps free + merge
            var full: MutableList<Profile?>? = ArrayList<Profile?>()
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < StoreData.MAX_PROFILES)) {
                var p: Profile? = prof("vless", (("h" + i____loop2) + ".example"), 443)
                (p)!!.id = ("id" + i____loop2)
                (full)!!.add(p)
                i____loop2++
            }
            var extra: Profile? = prof("vless", "extra.example", 443)
            (extra)!!.id = "extra"
            var ar: FreeConfigs.AddResult? = FreeConfigs.addChosen(ArrayList<Profile?>(full), java.util.Arrays.asList(extra))
            check("free-cap", (((ar)!!.added == 0) && ((ar)!!.capped == 1)))
            var mr: Organize.MergeResult? = Organize.mergeImport(full, java.util.Arrays.asList(extra))
            check("merge-cap", ((((mr)!!.added == 0) && ((mr)!!.capped == 1)) && (((mr)!!.profiles)!!.size == StoreData.MAX_PROFILES)))
            // 10. import base64 + BOM
            var link: String? = ("vless://11111111-1111-1111-1111-111111111111" + "@example.com:443?security=tls#X")
            var b64: String? = B64.encode((link)!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8))
            check("import-base64", ((Profile.parseImport(b64))!!.size == 1))
            check("decode-bom-base64", ((Profile.parseImport(Profile.decodeSubscription(("﻿" + b64))))!!.size == 1))
            // 11. routing rule validate at decode
            var rm: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (rm)!!.put("action", "direct")
            (rm)!!.put("domains", java.util.Arrays.asList("regexp:["))
            (rm)!!.put("ips", java.util.Arrays.asList("10.0.0.0/33"))
            (rm)!!.put("ports", "abc")
            var rule: Routing.Rule? = Routing.Rule.fromMap(rm)
            check("bad-rule-disabled", (!((rule)!!.enabled) && ((rule)!!.dropped > 0)))
            // 12. SS dialMode, mux garbage, fragment=0
            var ss: MutableList<Profile?>? = Profile.parseImport("ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?dialMode=oob.1#S")
            var ssOut: String? = (if ((ss)!!.isEmpty()) "" else XrayConfig.build((ss)!!.`get`(0), XrayConfig.Options()))
            check("ss-dialmode-kept", (ssOut)!!.contains("dialMode"))
            var muxP: Profile? = prof("vless", "example.com", 443)
            (muxP)!!.credential = (main)!!.credential
            ((muxP)!!.params)!!.put("mux", "garbage")
            check("mux-garbage-off", !((XrayConfig.build(muxP, XrayConfig.Options()))!!.contains("\"mux\"")))
            var fragP: Profile? = prof("vless", "example.com", 443)
            (fragP)!!.credential = (main)!!.credential
            ((fragP)!!.params)!!.put("security", "tls")
            ((fragP)!!.params)!!.put("fragment", "0")
            check("fragment-zero-off", (((AntiDpi.fromProfile(fragP))!!.validate())!!.isEmpty() && !((AntiDpi.fromProfile(fragP))!!.fragmentEnabled)))
            // 13. aether insecure+pin ready
            var ae: MutableList<Profile?>? = Profile.parseImport(("aether://?protocol=masque&insecure=1&pinSHA256=" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#AE"))
            check("aether-pin-ready", (!((ae)!!.isEmpty()) && "unsupported:pin-unsupported".equals(((ae)!!.`get`(0))!!.connectability())))
            // v2.36: pin not applied by engine
            // 14. typed pin import: SPKI pin preserved, decorative
            // on the Xray path; removed shadowtls link rejected.
            var sbJson: String? = ("{\"outbounds\":[{\"type\":\"trojan\",\"tag\":\"proxy\",\"server\":\"example.com\",\"server_port\":443,\"password\":\"pw\",\"tls\":{\"enabled\":true,\"insecure\":true,\"certificate_public_key_sha256\":[\"" + "a".repeat(64) + "\"]}}]}")
            var tuic: MutableList<Profile?>? = Profile.parseImport(sbJson)
            check("typed-pin-rejected", (tuic)!!.isEmpty())
            check("typed-spki-not-imported", (tuic)!!.isEmpty())
            check("shadowtls-link-rejected", (Profile.parseImport("shadowtls://pw@example.com:443#ST"))!!.isEmpty())
            // 15. subscription headers sanitize + support private
            var sub: Subscription? = Subscription()
            var h: MutableMap<String?, String?>? = HashMap<String?, String?>()
            (h)!!.put("profile-title", ("base64:" + B64.encode("T‮evil".toByteArray(java.nio.charset.StandardCharsets.UTF_8))))
            (h)!!.put("support-url", "https://127.0.0.1/admin")
            (sub)!!.applyHeaders(h)
            check("title-bidi-stripped", !(((sub)!!.title)!!.contains("‮")))
            check("support-private-rejected", ((sub)!!.supportUrl)!!.isEmpty())
            // 16. free unknown source = none
            check("free-unknown-source-none", (FreeConfigs.enabledSources("unknown-src"))!!.isEmpty())
            check("free-default-source", !((FreeConfigs.enabledSources(""))!!.isEmpty()))
            // 17. manual kcp + socks pass-only + http sni
            var f: ManualProfile.Fields? = ManualProfile.Fields()
            (f)!!.protocol = "vless"
            (f)!!.address = "example.com"
            (f)!!.port = "443"
            (f)!!.uuid = (main)!!.credential
            (f)!!.transport = "kcp"
            check("manual-kcp-ok", (ManualProfile.validate(f))!!.isEmpty())
            var sf: ManualProfile.Fields? = ManualProfile.Fields()
            (sf)!!.protocol = "socks"
            (sf)!!.address = "example.com"
            (sf)!!.port = "1080"
            (sf)!!.password = "secret"
            check("manual-socks-pass-kept", (ManualProfile.build(sf))!!.contains("secret"))
            var hf: ManualProfile.Fields? = ManualProfile.Fields()
            (hf)!!.protocol = "http"
            (hf)!!.address = "example.com"
            (hf)!!.port = "8443"
            (hf)!!.security = "tls"
            (hf)!!.sni = "sni.example.com"
            check("manual-http-sni-kept", (ManualProfile.build(hf))!!.contains("sni.example.com"))
            // 18. reality password re-import
            var rp: Profile? = prof("vless", "example.com", 443)
            (rp)!!.credential = (main)!!.credential
            ((rp)!!.params)!!.put("security", "reality")
            ((rp)!!.params)!!.put("pbk", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            ((rp)!!.params)!!.put("sid", "ab")
            var rOut: String? = (((((((("{\"outbounds\":[{\"tag\":\"proxy\"," + "\"protocol\":\"vless\",\"settings\":{\"address\":") + "\"example.com\",\"port\":443,\"id\":\"") + (main)!!.credential) + "\",\"encryption\":\"none\"},") + "\"streamSettings\":{\"security\":\"reality\",") + "\"realitySettings\":{\"serverName\":\"example.com\",") + "\"password\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",") + "\"shortId\":\"ab\"}}}]}")
            var rBack: MutableList<Profile?>? = Profile.parseImport(rOut)
            check("reality-password-roundtrip", (!((rBack)!!.isEmpty()) && !((((rBack)!!.`get`(0))!!.`param`("pbk"))!!.isEmpty())))
            (System.out)!!.println((((("V231: " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
