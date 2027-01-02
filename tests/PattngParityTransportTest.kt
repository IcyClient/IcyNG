package com.ali.icyng

/** h2/xdrive transports, leastLoad balancer, allowInsecure opt-in. */
class PattngParityTransportTest {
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
        internal @JvmStatic fun throwsBuild(p: Profile?): Boolean {
            return try {
                XrayConfig.build(p, XrayConfig.Options())
                false
            } catch (e: IllegalArgumentException) {
                true
            }
        }
        @JvmStatic fun main(args: Array<String?>?) {
            var uuid: String? = "11111111-2222-3333-4444-555555555555"
            var o: XrayConfig.Options? = XrayConfig.Options()

            // ---- transport naming / manual editor ----
            check("transports-offer-h2-xdrive",
                (ManualProfile.TRANSPORTS)!!.contains("h2")
                    && (ManualProfile.TRANSPORTS)!!.contains("xdrive"))
            check("normalize-http2-to-h2",
                "h2".equals(ManualProfile.normalizeTransport("HTTP2")))
            check("normalize-http-to-h2",
                "h2".equals(ManualProfile.normalizeTransport("http"))) // vc32900 th: type=http is h2
            check("visible-h2-host-path",
                (ManualProfile.visibleFields("vless", "h2", "tls"))!!.contains("host")
                    && (ManualProfile.visibleFields("vless", "h2", "tls"))!!.contains("path"))

            var mf: ManualProfile.Fields? = ManualProfile.Fields()
            (mf)!!.protocol = "vless"
            (mf)!!.name = "h2-manual"
            (mf)!!.address = "example.com"
            (mf)!!.port = "443"
            (mf)!!.uuid = uuid
            (mf)!!.transport = "http2"
            (mf)!!.security = "tls"
            (mf)!!.sni = "example.com"
            (mf)!!.host = "cdn.example.com"
            (mf)!!.path = "/h2path"
            check("manual-h2-valid", (ManualProfile.validate(mf))!!.isEmpty())
            var mp: Profile? = Profile.parse(ManualProfile.build(mf))
            check("manual-h2-roundtrip",
                mp != null && "h2".equals((mp)!!.`param`("type"))
                    && "cdn.example.com".equals((mp)!!.`param`("host"))
                    && (mp)!!.isConnectable())

            var xf: ManualProfile.Fields? = ManualProfile.Fields()
            (xf)!!.protocol = "vless"
            (xf)!!.name = "xdrive-manual"
            (xf)!!.address = "example.com"
            (xf)!!.port = "443"
            (xf)!!.uuid = uuid
            (xf)!!.transport = "xdrive"
            (xf)!!.security = "tls"
            (xf)!!.sni = "example.com"
            ((xf)!!.extraParams)!!.put("xdriveService", "google-drive")
            ((xf)!!.extraParams)!!.put("xdriveSecrets", "secret-a,secret-b")
            ((xf)!!.extraParams)!!.put("xdriveExtra", "{\"chunk\":1024}")
            check("manual-xdrive-valid", (ManualProfile.validate(xf))!!.isEmpty())
            var xp: Profile? = Profile.parse(ManualProfile.build(xf))
            check("manual-xdrive-roundtrip",
                xp != null && "xdrive".equals((xp)!!.`param`("type"))
                    && "google-drive".equals((xp)!!.`param`("xdriveService"))
                    && "secret-a,secret-b".equals((xp)!!.`param`("xdriveSecrets"))
                    && "{\"chunk\":1024}".equals((xp)!!.`param`("xdriveExtra"))
                    && (xp)!!.isConnectable())
            // toLink round-trip keeps type + xdrive params
            var xp2: Profile? = Profile.parse((xp)!!.toLink())
            check("xdrive-tolink-roundtrip",
                xp2 != null && "xdrive".equals((xp2)!!.`param`("type"))
                    && "secret-a,secret-b".equals((xp2)!!.`param`("xdriveSecrets")))

            ((xf)!!.extraParams)!!.put("xdriveExtra", "[1,2]")
            check("manual-xdrive-extra-must-be-object",
                (ManualProfile.validate(xf))!!.contains("xdriveExtra"))
            ((xf)!!.extraParams)!!.put("xdriveExtra", "{}")
            ((xf)!!.extraParams)!!.put("xdriveService", "bad service!")
            check("manual-xdrive-service-validated",
                (ManualProfile.validate(xf))!!.contains("xdriveService"))
            (mf)!!.transport = "http"
            check("manual-http-transport-normalized-h2",
                !(ManualProfile.validate(mf))!!.contains("transport")) // vc32900 th

            // ---- h2 emission ----
            var h2: Profile? = Profile.parse(
                "vless://" + uuid + "@example.com:443?type=h2&security=tls&sni=example.com&host=cdn.example.com,cdn2.example.com&path=%2Fh2path#h2")
            var h2Cfg: String? = XrayConfig.build(h2, o)
            check("h2-network", (h2Cfg)!!.contains("\"network\":\"h2\""))
            check("h2-httpSettings",
                (h2Cfg)!!.contains("\"httpSettings\":{\"host\":[\"cdn.example.com\",\"cdn2.example.com\"],\"path\":\"/h2path\"}"))
            var http2: Profile? = Profile.parse(
                "vless://" + uuid + "@example.com:443?type=http2&security=tls&sni=example.com#http2")
            check("http2-alias-emits-h2",
                (XrayConfig.build(http2, o))!!.contains("\"network\":\"h2\""))
            var httpT: Profile? = Profile.parse(
                "vless://" + uuid + "@example.com:443?type=http&security=tls&sni=example.com#http")
            check("http-transport-emits-h2",
                httpT != null && (httpT)!!.isConnectable()
                    && (XrayConfig.build(httpT, o))!!.contains("\"network\":\"h2\"")) // vc32900 th

            // ---- xdrive emission ----
            var xd: Profile? = Profile.parse(
                "vless://" + uuid + "@example.com:443?type=xdrive&security=tls&sni=example.com"
                    + "&flow=xtls-rprx-vision&mux=0&xdriveSecrets=secret-a,secret-b"
                    + "&xdriveExtra=%7B%22chunk%22%3A1024%7D#xd")
            var xdCfg: String? = XrayConfig.build(xd, o)
            check("xdrive-network", (xdCfg)!!.contains("\"network\":\"xdrive\""))
            check("xdrive-default-service",
                (xdCfg)!!.contains("\"xdriveSettings\":{\"service\":\"google-drive\""))
            check("xdrive-secrets",
                (xdCfg)!!.contains("\"secrets\":[\"secret-a\",\"secret-b\"]"))
            check("xdrive-extra-passthrough",
                (xdCfg)!!.contains("\"extra\":{\"chunk\":1024}"))
            check("xdrive-mux-forced",
                (xdCfg)!!.contains("\"multiplex\":{\"maxInnerConns\":8}"))
            check("xdrive-flow-dropped", !(xdCfg)!!.contains("xtls-rprx-vision"))

            var xdTrojan: Profile? = Profile.parse(
                "trojan://fakepass@example.com:443?type=xdrive&security=tls&sni=example.com&xdriveService=custom-svc#xdt")
            var xdTrojanCfg: String? = XrayConfig.build(xdTrojan, o)
            check("xdrive-trojan-service",
                (xdTrojanCfg)!!.contains("\"service\":\"custom-svc\""))
            // Legacy top-level mux rejected (current core ignores
            // it); trojan xdrive emits no fake mux block.
            check("xdrive-trojan-mux-forced",
                !(xdTrojanCfg)!!.contains("\"mux\":{"))

            var xdBadExtra: Profile? = Profile.parse(
                "vless://" + uuid + "@example.com:443?type=xdrive&security=tls&sni=example.com&xdriveExtra=notjson#xdb")
            check("xdrive-bad-extra-throws", throwsBuild(xdBadExtra))
            var xdBadService: Profile? = Profile.parse(
                "vless://" + uuid + "@example.com:443?type=xdrive&security=tls&sni=example.com&xdriveService=bad%20svc#xds")
            check("xdrive-bad-service-throws", throwsBuild(xdBadService))

            // ---- leastLoad balancer ----
            var lo: XrayConfig.Options? = XrayConfig.Options()
            // observatoryType stays at its leastPing default: the
            // strategy alone must pull in burstObservatory.
            (lo)!!.pool = java.util.Arrays.asList(
                Profile.parse("vless://" + uuid + "@example.com:443?type=tcp&security=tls&sni=example.com#a"),
                Profile.parse("vless://" + uuid + "@example.org:443?type=tcp&security=tls&sni=example.org#b"))
            (lo)!!.balancerStrategy = "leastLoad"
            var loCfg: String? = XrayConfig.build(((lo)!!.pool)!!.get(0), lo)
            check("leastload-strategy-emitted",
                (loCfg)!!.contains("\"strategy\":{\"type\":\"leastLoad\"}"))
            check("leastload-burst-observatory",
                (loCfg)!!.contains("\"burstObservatory\"")
                    && (loCfg)!!.contains("\"httpMethod\":\"HEAD\"")
                    && (loCfg)!!.contains("\"sampling\":2"))

            // ---- allowInsecure explicit opt-in ----
            var insecure: Profile? = Profile.parse(
                "vless://" + uuid + "@example.com:443?type=tcp&security=tls&sni=example.com&allowInsecure=1#ins")
            check("insecure-no-consent-not-connectable",
                insecure != null && !(insecure)!!.isConnectable())
            check("insecure-no-consent-not-emitted",
                !(XrayConfig.build(insecure, o))!!.contains("\"allowInsecure\":true"))
            ((insecure)!!.params)!!.put("user_allow_insecure", "1")
            // vc32800: consent alone never emits allowInsecure
            // (current core removed it); TOFU pin capture injects
            // pcs before connect, pin then makes it connectable.
            check("insecure-with-consent-connectable", !(insecure)!!.isConnectable())
            check("insecure-with-consent-emitted",
                throwsBuild(insecure))

            var pinned: Profile? = Profile.parse(
                "vless://" + uuid + "@example.com:443?type=tcp&security=tls&sni=example.com&allowInsecure=1&pcs="
                    + "a".repeat(64) + "#pin")
            ((pinned)!!.params)!!.put("user_allow_insecure", "1")
            var pinnedCfg: String? = XrayConfig.build(pinned, o)
            check("pin-wins-over-consent",
                (pinnedCfg)!!.contains("\"pinnedPeerCertSha256\"")
                    && !(pinnedCfg)!!.contains("\"allowInsecure\":true"))

            // Custom config: imported ask stripped without consent;
            // with consent but no pin it fails explicitly (vc32800
            // TOFU pin required), never emits allowInsecure.
            var custom: Profile? = Profile()
            (custom)!!.protocol = "custom"
            (custom)!!.name = "c"
            ((custom)!!.params)!!.put("rawConfig",
                "{\"inbounds\":[],\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\","
                    + "\"settings\":{\"address\":\"a.example.com\",\"port\":443,\"id\":\"x\"},"
                    + "\"streamSettings\":{\"security\":\"tls\","
                    + "\"tlsSettings\":{\"allowInsecure\":true}}}]}")
            check("custom-insecure-stripped-no-consent",
                !(XrayConfig.build(custom, o))!!.contains("allowInsecure"))
            ((custom)!!.params)!!.put("user_allow_insecure", "1")
            check("custom-insecure-emitted-with-consent",
                throwsBuild(custom))

            (System.out)!!.println(
                "PattngParityTransport: " + passed + " passed, " + failed + " failed")
            if (failed > 0) System.exit(1)
        }
    }
}
