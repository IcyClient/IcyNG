package com.ali.icyng

import java.util.*

open class V285ATest {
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
        internal @JvmStatic fun padPayload(totalChars: Int, fill: Char): String? {
            var head: String? = "{\"profiles\":[],\"pad\":\""
            var tail: String? = "\"}"
            var sb: StringBuilder? = StringBuilder(totalChars)
            (sb)!!.append(head)
            var i____loop1: Int = ((head)!!.length + (tail)!!.length)
            __loop1@ while ((i____loop1 < totalChars)) {
                (sb)!!.append(fill)
                i____loop1++
            }
            (sb)!!.append(tail)
            return (sb)!!.toString()
        }
        @JvmStatic fun main(a: Array<String?>?) {
            var pw: String? = "correct horse battery"
            var cap: Int = ((16 * 1024) * 1024)
            // --- Backup near the store cap (v2.85) ---
            // Single source of truth for the char cap decode/isCorrupt use.
            check("blob-cap-constant", (StoreData.MAX_BLOB_CHARS == cap))
            check("corrupt-at-cap-ok", !(StoreData.isCorrupt(padPayload(cap, 'a'))))
            check("corrupt-over-cap", StoreData.isCorrupt(padPayload((cap + 1), 'a')))
            // A payload over the char cap but under the 20MiB byte cap
            // used to encrypt fine and then be refused as "corrupt" on
            // import: export must refuse it up front instead.
            var overRefused: Boolean = false
            try {
                Backup.encrypt(pw, padPayload((cap + 1000), 'a'))
            } catch (e: IllegalArgumentException) {
                overRefused = true
            }
            check("encrypt-over-store-cap-refused", overRefused)
            // Multibyte payload under the char cap but over 16MiB of
            // UTF-8 bytes is a legitimate near-cap store: it must keep
            // round-tripping (the byte cap must not drop to 16MiB).
            var fa: String? = padPayload(8600000, 'س')
            check("multibyte-bytes-over-16mib", ((((fa)!!.toByteArray(charset("UTF-8")))!!.size > cap) && ((fa)!!.length < cap)))
            var faBack: String? = Backup.decrypt(pw, Backup.encrypt(pw, fa))
            check("multibyte-near-cap-roundtrip", (((faBack)!!.length == (fa)!!.length) && !(StoreData.isCorrupt(faBack))))
            // --- Percent-encoded consent marker in a map link ---
            // ?%75ser_dns_outside=1 contains no literal "user", so the
            // old map-branch gate skipped scrubbing it entirely.
            var pct: String? = (((("{\"profiles\":[{\"link\":\"vless://" + "11111111-1111-4111-8111-111111111111@h.example:443") + "?%75ser_dns_outside=1&%75ser_allow_insecure=1") + "&scan_fresh=1&dns_inside=0#x\",") + "\"params\":{\"scan_fresh\":\"1\",\"dns_inside\":\"0\"}}]}")
            var pctStripped: String? = Backup.stripDnsOutsideProvenance(pct)
            check("pct-encoded-marker-stripped", (((!((pctStripped)!!.contains("ser_dns_outside")) && !((pctStripped)!!.contains("ser_allow_insecure"))) && !((pctStripped)!!.contains("scan_fresh"))) && (pctStripped)!!.contains("dns_inside=0")))
            // --- Subscription secrets never leave in a new backup ---
            // Import discards customHeaders/allowInsecureHttp anyway;
            // export must not carry the credential header in the file.
            var subPayload: String? = (((("{\"profiles\":[{\"params\":" + "{\"customHeaders\":\"keep-me\"}}],\"subscriptions\":[{") + "\"url\":\"https://panel.example/sub\",") + "\"customHeaders\":{\"Authorization\":\"hdr-secret-value\"},") + "\"allowInsecureHttp\":true}]}")
            var exported: String? = Backup.decrypt(pw, Backup.encrypt(pw, subPayload))
            check("export-no-header-secret", ((!((exported)!!.contains("hdr-secret-value")) && !((exported)!!.contains("allowInsecureHttp"))) && (exported)!!.contains("https://panel.example/sub")))
            check("export-keeps-profile-param", (exported)!!.contains("keep-me"))
            // Decrypt side keeps them, so an old/foreign backup still
            // gets its dropped/reset counts disclosed at import.
            check("decrypt-strip-keeps-headers-for-disclosure", (Backup.stripDnsOutsideProvenance(subPayload))!!.contains("hdr-secret-value"))
            var cleanSub: String? = ("{\"subscriptions\":[{\"url\":\"https://p.example/s\"," + "\"customHeaders\":{},\"allowInsecureHttp\":false}]}")
            check("export-clean-sub-identical", (Backup.stripBackupExport(cleanSub))!!.equals(cleanSub))
            // --- profileJson must not leak the detour hop ---
            var p: Profile? = Profile()
            (p)!!.protocol = "vless"
            (p)!!.address = "h.example"
            (p)!!.port = 443
            (p)!!.name = "x"
            (p)!!.credential = "11111111-1111-4111-8111-111111111111"
            ((p)!!.params)!!.put("detour_protocol", "socks")
            ((p)!!.params)!!.put("detour_address", "127.0.0.1")
            ((p)!!.params)!!.put("detour_port", "1080")
            ((p)!!.params)!!.put("detour_credential", "detour-secret-value")
            ((p)!!.params)!!.put("scan_fresh", "1")
            var json: String? = StoreData.profileJson(p)
            check("profilejson-no-detour-secret", (((!((json)!!.contains("detour-secret-value")) && !((json)!!.contains("detour_credential"))) && !((json)!!.contains("scan_fresh"))) && (json)!!.contains("detour_broken")))
            var re: MutableList<Profile?>? = Profile.parseImport(json)
            check("profilejson-detour-failclosed", ((((re)!!.size == 1) && (((re)!!.`get`(0))!!.`param`("detour_credential"))!!.isEmpty()) && "1".equals(((re)!!.`get`(0))!!.`param`("detour_broken"))))
            // --- sanitizeBackupImport strips profile consent markers ---
            var d: StoreData.Data? = StoreData.Data()
            var q: Profile? = Profile()
            (q)!!.protocol = "aether"
            ((q)!!.params)!!.put("dns_inside", "0")
            ((q)!!.params)!!.put("user_dns_outside", "1")
            ((q)!!.params)!!.put("user_allow_insecure", "1")
            ((q)!!.params)!!.put("scan_fresh", "1")
            (q)!!.rawLink = "aether://h.example:443?dns_inside=0&user_dns_outside=1"
            ((d)!!.profiles)!!.add(q)
            var f: Profile? = Profile()
            (f)!!.protocol = "aether"
            ((f)!!.params)!!.put("dns_inside", "0")
            ((f)!!.params)!!.put("user_dns_outside", "1")
            ((d)!!.freeProfiles)!!.add(f)
            StoreData.sanitizeBackupImport(d)
            check("sanitize-profile-markers", (((((q)!!.effectiveDnsInside() && !(((q)!!.params)!!.containsKey("user_allow_insecure"))) && !(((q)!!.params)!!.containsKey("scan_fresh"))) && !(((q)!!.rawLink)!!.contains("user_dns_outside"))) && ((q)!!.rawLink)!!.contains("dns_inside=0")))
            check("sanitize-free-markers", (f)!!.effectiveDnsInside())
            // --- Data.copy keeps backup disclosure counts ---
            var c: StoreData.Data? = StoreData.Data()
            (c)!!.backupHeadersDropped = 3
            (c)!!.backupInsecureReset = 2
            var cc: StoreData.Data? = (c)!!.copy()
            check("copy-backup-counts", (((cc)!!.backupHeadersDropped == 3) && ((cc)!!.backupInsecureReset == 2)))
            (System.out)!!.println((((("V285A: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
