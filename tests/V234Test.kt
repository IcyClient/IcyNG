package com.ali.icyng

import java.util.*

open class V234Test {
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
            // Custom MITM/Serverless LAN private block (v2.33 audit)
            var base: String? = "\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"address\":\"example.com\",\"port\":443,\"id\":\"11111111-1111-1111-1111-111111111111\",\"encryption\":\"none\"}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}]"
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.lanShare = true
            (o)!!.proxyUser = "u"
            (o)!!.proxyPass = "p"
            (o)!!.iranBypass = true
            var `out`: String? = XrayConfig.build(custom((("{" + base) + ",\"routing\":{\"rules\":[{\"inboundTag\":\"mixed-in\",\"ip\":[\"geoip:ir\"],\"outboundTag\":\"direct\"}]}}")), o)
            check("custom-lan-private-block", (`out`)!!.contains("\"geoip:private\""))
            check("custom-private-block-before-direct", (((`out`)!!.indexOf("geoip:private") >= 0) && ((`out`)!!.indexOf("geoip:private") < (`out`)!!.indexOf("geoip:ir"))))
            check("custom-private-block-scoped-lan", ((`out`)!!.contains("\"socks-lan\"") && (`out`)!!.contains("\"http-lan\"")))
            check("custom-block-outbound-added", ((`out`)!!.contains("\"tag\":\"block\"") && (`out`)!!.contains("\"protocol\":\"direct\"") && (`out`)!!.contains("\"firewall\"")))
            check("custom-dns-rule-still-first", (((`out`)!!.indexOf("\"dns-in\"") >= 0) && ((`out`)!!.indexOf("\"dns-in\"") < (`out`)!!.indexOf("geoip:private"))))
            // No LAN: loopback socks still blocked from private
            var out2: String? = XrayConfig.build(custom((("{" + base) + "}")), XrayConfig.Options())
            check("custom-loopback-private-block", (out2)!!.contains("\"geoip:private\""))
            // Import parse caps
            var sb: StringBuilder? = StringBuilder()
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 2500)) {
                (sb)!!.append("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#x\n")
                i____loop1++
            }
            check("parse-many-capped", ((Profile.parseMany((sb)!!.toString()))!!.size == Profile.MAX_PARSE_PROFILES))
            var big: CharArray? = CharArray((Profile.MAX_IMPORT_CHARS + 1))
            Arrays.fill(big, 'a')
            check("parse-import-oversize-empty", (Profile.parseImport(String((big)!!)))!!.isEmpty())
            check("parse-many-oversize-empty", (Profile.parseMany(String((big)!!)))!!.isEmpty())
            check("json-import-oversize-empty", ((Profile.parseJsonImportReport(String((big)!!)))!!.profiles)!!.isEmpty())
            // JSON outbound cap
            var js: StringBuilder? = StringBuilder("{\"outbounds\":[")
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 2100)) {
                if ((i____loop2 > 0)) {
                    (js)!!.append(',')
                }
                (((js)!!.append("{\"protocol\":\"vless\",\"tag\":\"t"))!!.append(i____loop2))!!.append("\",\"settings\":{\"address\":\"example.com\",\"port\":443,\"id\":\"11111111-1111-1111-1111-111111111111\"}}")
                i____loop2++
            }
            (js)!!.append("]}")
            var rep: Profile.ImportReport? = Profile.parseJsonImportReport((js)!!.toString())
            check("json-profiles-capped", ((((rep)!!.profiles)!!.size == Profile.MAX_PARSE_PROFILES) && ((rep)!!.rejectedInvalid >= 100)))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
