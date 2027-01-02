package com.ali.icyng

import java.util.*

open class V223Test {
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
        internal @JvmStatic fun prof(proto: String?, addr: String?, port: Int): Profile? {
            var p: Profile? = Profile()
            (p)!!.protocol = proto
            (p)!!.address = addr
            (p)!!.port = port
            (p)!!.name = ((proto + "-") + addr)
            (p)!!.id = (p)!!.computeId()
            return p
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Proxy-only MITM/Serverless must probe; TUN MITM need not.
            check("probe-proxyonly-mitm", Health.probeRequired(false, true))
            check("probe-tun-mitm-not-required", !(Health.probeRequired(false, false)))
            check("probe-normal", Health.probeRequired(true, false))
            check("connected-needs-probe", (!(Health.canClaimConnected(true, false, true, false)) && Health.canClaimConnected(true, false, true, true)))
            // Ping sort: real group before TCP group, never interleaved.
            var tcpFast: Profile? = prof("vless", "a.example", 443)
            (tcpFast)!!.tcpPingMs = (10).toLong()
            (tcpFast)!!.lastPingKind = "tcp"
            var realSlow: Profile? = prof("vless", "b.example", 443)
            (realSlow)!!.pingMs = (900).toLong()
            (realSlow)!!.lastPingKind = "real"
            var realFast: Profile? = prof("vless", "c.example", 443)
            (realFast)!!.pingMs = (50).toLong()
            (realFast)!!.lastPingKind = "real"
            var none: Profile? = prof("vless", "d.example", 443)
            var sorted: MutableList<Profile?>? = Organize.sortProfiles(java.util.Arrays.asList(tcpFast, none, realSlow, realFast), "ping")
            check("sort-real-before-tcp", (((((sorted)!!.`get`(0) == realFast) && ((sorted)!!.`get`(1) == realSlow)) && ((sorted)!!.`get`(2) == tcpFast)) && ((sorted)!!.`get`(3) == none)))
            // geoip rule carries per-rule domainStrategy.
            var ip: Routing.Rule? = Routing.Rule("x", Routing.ACTION_DIRECT)
            ((ip)!!.ips)!!.add("geoip:ir")
            check("geoip-rule-domainstrategy", (XrayConfig.ruleJson(ip, false))!!.contains("\"domainStrategy\":\"IPIfNonMatch\""))
            // Normal config Iran rules present.
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.iranBypass = true
            var cfg: String? = XrayConfig.build(prof("vless", "example.com", 443), o, false)
            check("iran-rules-normal", ((cfg)!!.contains("geosite:category-ir") && (cfg)!!.contains("geoip:ir")))
            // Custom config gets Iran direct injected + direct outbound.
            var custom: Profile? = prof("custom", "", 0)
            ((custom)!!.params)!!.put("customKind", "serverless")
            ((custom)!!.params)!!.put("rawConfig", "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\",\"streamSettings\":{\"finalMask\":{\"tcp\":[{\"type\":\"fragment\"}]}}}],\"routing\":{\"rules\":[{\"type\":\"field\",\"outboundTag\":\"proxy\"}]}}")
            var cc: String? = XrayConfig.build(custom, o, false)
            check("iran-rules-custom", (((cc)!!.contains("geosite:category-ir") && (cc)!!.contains("geoip:ir")) && (cc)!!.contains("\"tag\":\"direct\"")))
            // Idempotent: second build from injected config does not duplicate.
            var custom2: Profile? = prof("custom", "", 0)
            ((custom2)!!.params)!!.put("customKind", "serverless")
            ((custom2)!!.params)!!.put("rawConfig", cc)
            var cc2: String? = XrayConfig.build(custom2, o, false)
            check("iran-rules-custom-idempotent", (((java.util.regex.Pattern.compile("geoip:ir").split((cc2)!!, -(1)))!!.size - 1) == 1))
            // CertGen NameConstraints permitted DNS only.
            var g: CertGen.Generated? = CertGen.generate("IcyNG Personal CA")
            var b64: String? = (((g)!!.certPem)!!.replace(Regex("-----[^-]+-----"), ""))!!.replace(Regex("\\s"), "")
            var cert: java.security.cert.X509Certificate? = (((java.security.cert.CertificateFactory.getInstance("X.509"))!!.generateCertificate(java.io.ByteArrayInputStream((java.util.Base64.getDecoder())!!.decode(b64)))) as java.security.cert.X509Certificate?)
            check("cert-nameconstraints", (((((cert)!!.getExtensionValue("2.5.29.30") != null) && ((cert)!!.getCriticalExtensionOIDs() != null)) && ((cert)!!.getCriticalExtensionOIDs())!!.contains("2.5.29.30")) && ((cert)!!.getBasicConstraints() == 0)))
            (System.out)!!.println((((("V223: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
