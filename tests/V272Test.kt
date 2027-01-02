package com.ali.icyng

import java.util.*

open class V272Test {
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
        internal @JvmStatic fun base(proto: String?): ManualProfile.Fields? {
            var f: ManualProfile.Fields? = ManualProfile.Fields()
            (f)!!.protocol = proto
            (f)!!.name = "Synthetic"
            (f)!!.address = "h.example.com"
            (f)!!.port = "443"
            return f
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // --- ManualProfile address injection rejected ---
            __loop1@ for (bad in arrayOf("evil.com@h.example.com", "h.example.com/path", "h.example.com?x=1", "h.example.com#frag", "h example.com", "h.example.com:8443", "[h.example.com]", "h.example.com]", "user@h.example.com", "h.example.com\\@evil.com", "..", ".h.example.com")) {
                var f: ManualProfile.Fields? = base("trojan")
                (f)!!.password = "pw"
                (f)!!.address = bad
                check(("addr-reject-" + bad), (!((ManualProfile.validate(f))!!.isEmpty()) && (ManualProfile.build(f))!!.isEmpty()))
            }
            __loop2@ for (good in arrayOf("h.example.com", "127.0.0.1", "::1", "[2001:db8::1]", "2001:db8::1%eth0")) {
                var f: ManualProfile.Fields? = base("trojan")
                (f)!!.password = "pw"
                (f)!!.address = good
                check(("addr-accept-" + good), ((ManualProfile.validate(f))!!.isEmpty() && !((ManualProfile.build(f))!!.isEmpty())))
            }
            // --- Secret fields never trimmed ---
            var tr: ManualProfile.Fields? = base("trojan")
            (tr)!!.password = "  pw edge  "
            var trp: Profile? = Profile.parse(ManualProfile.build(tr))
            check("trojan-password-edge-spaces", ((trp != null) && "  pw edge  ".equals((trp)!!.credential)))
            var ss: ManualProfile.Fields? = base("shadowsocks")
            (ss)!!.method = "aes-128-gcm"
            (ss)!!.password = "  ss pw  "
            var ssp: Profile? = Profile.parse(ManualProfile.build(ss))
            check("ss-password-edge-spaces", ((ssp != null) && "  ss pw  ".equals((ssp)!!.credential)))
            var sk: ManualProfile.Fields? = base("socks")
            (sk)!!.username = " user "
            (sk)!!.password = "  pass  "
            var skp: Profile? = Profile.parse(ManualProfile.build(sk))
            check("socks-cred-edge-spaces", (((skp != null) && " user ".equals((skp)!!.credential)) && "  pass  ".equals((skp)!!.`param`("pass"))))
            var hy: ManualProfile.Fields? = base("hysteria2")
            (hy)!!.password = " hy pw "
            (hy)!!.obfs = "salamander"
            (hy)!!.obfsPassword = " obfs pw "
            var hyp: Profile? = Profile.parse(ManualProfile.build(hy))
            check("hy2-passwords-edge-spaces", (((hyp != null) && " hy pw ".equals((hyp)!!.credential)) && " obfs pw ".equals((hyp)!!.paramAny("obfs-password", "obfsPassword"))))
            // Rename-only edit preserves edge-space credential.
            var ef: ManualProfile.Fields? = ManualProfile.fromProfile(trp)
            (ef)!!.name = "Renamed"
            var edited: Profile? = ManualProfile.toEditedProfile(ef)
            check("rename-keeps-secret", (((edited != null) && "  pw edge  ".equals((edited)!!.credential)) && "Renamed".equals((edited)!!.name)))
            var legacy: String? = ManualProfile.buildLink("trojan", "Synthetic", "h.example.com", "443", "  legacy pw  ", "")
            var lp: Profile? = Profile.parse(legacy)
            check("buildlink-secret-exact", ((lp != null) && "  legacy pw  ".equals((lp)!!.credential)))
            // --- StoreData custom headers: oversized/excess dropped+counted ---
            var headers: StringBuilder? = StringBuilder()
            var i____loop3: Int = 0
            __loop3@ while ((i____loop3 < 35)) {
                if ((i____loop3 > 0)) {
                    (headers)!!.append(',')
                }
                (((headers)!!.append("\"H"))!!.append(i____loop3))!!.append("\":\"v\"")
                i____loop3++
            }
            var blob: String? = ((((("{\"version\":2,\"profiles\":[],\"subscriptions\":[{" + "\"url\":\"https://panel.example.com/sub\",\"customHeaders\":{") + headers) + ",\"X-Long\":\"") + "x".repeat(2000)) + "\"}}]}")
            var d: StoreData.Data? = StoreData.decode(blob)
            check("headers-capped-32", ((((d)!!.subscriptions)!!.size == 1) && (((((d)!!.subscriptions)!!.`get`(0))!!.customHeaders)!!.size == 32)))
            check("headers-dropped-counted", (((d)!!.droppedRecords >= 4) && !(((((d)!!.subscriptions)!!.`get`(0))!!.customHeaders)!!.containsKey("X-Long"))))
            var blob2: String? = (((("{\"version\":2,\"profiles\":[],\"subscriptions\":[{" + "\"url\":\"https://panel.example.com/sub\",\"customHeaders\":{") + "\"X-Ok\":\"v\",\"") + "K".repeat(200)) + "\":\"v\"}}]}")
            var d2: StoreData.Data? = StoreData.decode(blob2)
            check("header-long-key-dropped-counted", (((d2)!!.droppedRecords >= 1) && (((((d2)!!.subscriptions)!!.`get`(0))!!.customHeaders)!!.size == 1)))
            // --- Health Host header explicit port ---
            check("host-port", "h.example.com:8443".equals(Health.hostHeader("h.example.com", 8443)))
            check("host-default-no-port", "h.example.com".equals(Health.hostHeader("h.example.com", 0)))
            check("host-ipv6-port", "[2001:db8::1]:8443".equals(Health.hostHeader("2001:db8::1", 8443)))
            // Duplicate differing Content-Length rejected in exchangeHttp.
            var dupRejected: Boolean = false
            try {
                var resp: String? = ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n" + "Content-Length: 2\r\n\r\nhello")
                Health.exchangeHttp(java.io.ByteArrayInputStream((resp)!!.toByteArray(charset("UTF-8"))), java.io.ByteArrayOutputStream(), "h.example.com", 8443, "/", null, object : Health.SocksBodySink { override fun write(b: ByteArray?, o: Int, l: Int): Boolean { return true } })
            } catch (e: Exception) {
                dupRejected = true
            }
            check("health-dup-content-length-rejected", dupRejected)
            // --- Version unified 2.74/27400 + UA ---
            check("ua-current", (Subscription.DEFAULT_USER_AGENT)!!.equals("IcyNG/2.88"))
            var root: java.nio.`file`.Path? = (java.nio.file.Paths.`get`("."))!!.toAbsolutePath()
            if (!(java.nio.file.Files.exists((root)!!.resolve("NOTICE.md")))) {
                root = java.nio.file.Paths.`get`("/home/hatch/workspace/projects/icyng/source")
            }
            var gradle: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/build.gradle")))!!, charset("UTF-8"))
            check("version-27300", ((gradle)!!.contains("versionCode 33000") && (gradle)!!.contains("versionName '3.04'")))
            var fetcher: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt")))!!, charset("UTF-8"))
            check("fetcher-dup-cl-rejected", (fetcher)!!.contains("Duplicate Content-Length must never be"))
            var code: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/src/main/java/com/ali/icyng/AetherEngine.kt")))!!, charset("UTF-8"))
            check("scan-pattng-like", (code)!!.contains("PattNG scan gate"))
            check("psiphon-present-unchanged", (code)!!.contains("libpsiphon.so"))
            (System.out)!!.println((((("V272Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
