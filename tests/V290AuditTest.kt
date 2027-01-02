package com.ali.icyng

object V290AuditTest {
    private var passed = 0
    private var failed = 0

    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }

    @JvmStatic fun main(a: Array<String?>?) {
        val uuid = "11111111-2222-3333-4444-555555555555"
        // vmess unknown field edit roundtrip
        val j = "{\"v\":\"2\",\"ps\":\"x\",\"add\":\"h.example.com\",\"port\":\"443\",\"id\":\"" + uuid + "\",\"tls\":\"tls\",\"customField\":\"abc\"}"
        val vm = Profile.parse("vmess://" + B64.encode(j.toByteArray(Charsets.UTF_8)))
        check("vmess-parse", vm != null)
        val mf = ManualProfile.fromProfile(vm); mf!!.name = "y"
        check("vmess-edit-roundtrip", ManualProfile.toEditedProfile(mf) != null)
        // base64 clash YAML not imported
        val clash = "proxies:\n  - name: z\n    type: ss\n    server: example.com\n    port: 443\n    cipher: aes-256-gcm\n    password: secretpw\n"
        val b64Clash = Profile.parseImportResult(B64.encode(clash.toByteArray(Charsets.UTF_8)))!!
        check("b64-clash-not-imported", b64Clash.profiles!!.isEmpty() && b64Clash.truncated)
        // allow_insecure alias preserved in edit (still flagged, not silently ready)
        val al = Profile.parse("vless://" + uuid + "@h.example.com:443?security=tls&allow_insecure=1#x")
        val af = ManualProfile.fromProfile(al)
        val builtAl = ManualProfile.build(af)
        check("allow-insecure-alias-edit", builtAl!!.contains("allowInsecure=1"))
        // identity alias
        val i1 = Profile.parse("vless://" + uuid + "@h.example.com:443?security=tls&allow_insecure=1#x")
        val i2 = Profile.parse("vless://" + uuid + "@h.example.com:443?security=tls&insecure=1#y")
        check("identity-alias", i1!!.id == i2!!.id)
        // invalid hosts rejected
        check("host-ipv6-invalid", Profile.parse("vless://" + uuid + "@[1::2::3]:443?security=tls#x") == null)
        check("host-ipv4-invalid", Profile.parse("vless://" + uuid + "@999.999.999.999:443?security=tls#x") == null)
        check("host-at-encoded", Profile.parse("vless://" + uuid + "@a%40b.example.com:443?security=tls#x") == null)
        // uuid connectability
        val bad = Profile.parse("vless://not-a-uuid@h.example.com:443?security=tls#x")
        check("uuid-not-ready", bad == null || "ready" != bad.connectability())
        // consent markers not in built link
        val cm = Profile.parse("vless://" + uuid + "@h.example.com:443?security=tls#x")
        cm!!.params!!.put("user_allow_insecure", "1"); cm.params!!.put("user_dns_outside", "1"); cm.params!!.put("scan_fresh", "1")
        val built = ManualProfile.build(ManualProfile.fromProfile(cm))
        check("consent-not-in-link", built != null && !built.contains("user_allow") && !built.contains("user_dns") && !built.contains("scan_fresh"))
        // quota overflow
        val s = Subscription(); s.uploadBytes = Long.MAX_VALUE; s.downloadBytes = 1; s.totalBytes = Long.MAX_VALUE
        check("quota-overflow", s.usedBytes() > 0 && s.quotaPercent() == 100)
        // surrogate name
        val sb = StringBuilder(); for (i in 0 until 127) sb.append('a'); sb.append("\uD83D\uDE00")
        val sn = Profile.sanitizeName(sb.toString())!!
        check("name-surrogate", sn.isEmpty() || !Character.isHighSurrogate(sn[sn.length - 1]))
        // vmess decimal port rejected
        val j2 = "{\"v\":\"2\",\"ps\":\"x\",\"add\":\"h.example.com\",\"port\":443.9,\"id\":\"" + uuid + "\"}"
        check("vmess-decimal-port", Profile.parse("vmess://" + B64.encode(j2.toByteArray(Charsets.UTF_8))) == null)
        // feedback redaction
        val r = Feedback.sanitize("node1.example.link password is hunter2 token abcdef0123456789 0123456789abcdef0123456789abcdef wss://node.example.link/ws?token=<redacted>")!!
        check("feedback-redact", !r.contains("example.link") && !r.contains("hunter2") && !r.contains("abcdef0123456789") && !r.contains("0123456789abcdef0123"))
        println("V290Audit $passed PASS $failed FAIL")
        if (failed > 0) System.exit(1)
    }
}
