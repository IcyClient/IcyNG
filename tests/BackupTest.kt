package com.ali.icyng


/**
 * Encrypted-backup tests (synthetic payloads/passwords only): round-trip,
 * wrong password, tamper (ciphertext/header), expiry, downgrade/DoS
 * guards, size caps, PBKDF2 RFC vectors, Base64 codec.
 */
open class BackupTest {
    internal fun interface Throwing {
        fun run()
    }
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
        internal @JvmStatic fun throwsIae(t: BackupTest.Throwing?): Boolean {
            try {
                (t)!!.run()
                return false
            } catch (e: IllegalArgumentException) {
                return true
            } catch (e: Exception) {
                return false
            }
        }
        internal @JvmStatic fun hex(b: ByteArray?): String? {
            var sb: StringBuilder? = StringBuilder()
            __loop1@ for (x in (b)!!) {
                (sb)!!.append(java.lang.String.format("%02x", ((x).toInt() and 0xff)))
            }
            return (sb)!!.toString()
        }
        /** Flip one Base64 char inside a JSON string field's value. */
        internal @JvmStatic fun tamperField(envelope: String?, `field`: String?): String? {
            var m: MutableMap<String?, Any?>? = MiniJson.parseObject(envelope)
            var v: String? = (((m)!!.`get`(`field`)) as String?)
            var c: Char = (v)!![4]
            var flipped: Char = (if ((c == 'A')) 'B' else 'A')
            (m)!!.put(`field`, (((v)!!.substring(0, 4) + flipped) + (v)!!.substring(5)))
            return MiniJson.stringify(m)
        }
        internal @JvmStatic fun withField(envelope: String?, `field`: String?, `value`: Any?): String? {
            var m: MutableMap<String?, Any?>? = MiniJson.parseObject(envelope)
            (m)!!.put(`field`, `value`)
            return MiniJson.stringify(m)
        }
        @JvmStatic fun main(args: Array<String?>?) {
            var pw: String? = "correct-horse-42"
            var payload: String? = "{\"profiles\":[\"synthetic\"],\"note\":\"line1\\nline2\"}"
            // PBKDF2-HMAC-SHA256 known vectors (password/salt)
            check("pbkdf2 vector c=1", (hex(Backup.deriveKey("password", "salt".toByteArray(java.nio.charset.StandardCharsets.UTF_8), 1)))!!.equals("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"))
            check("pbkdf2 vector c=4096", (hex(Backup.deriveKey("password", "salt".toByteArray(java.nio.charset.StandardCharsets.UTF_8), 4096)))!!.equals("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"))
            // Base64 codec round-trip + strictness
            var b64ok: Boolean = true
            var len____loop2: Int = 0
            __loop2@ while ((len____loop2 <= 64)) {
                var `data`: ByteArray? = ByteArray(len____loop2)
                var i____loop3: Int = 0
                __loop3@ while ((i____loop3 < len____loop2)) {
                    (`data`)!![i____loop3] = (((i____loop3 * 37) + len____loop2)).toByte()
                    i____loop3++
                }
                if (!(java.util.Arrays.equals(`data`, Backup.b64Decode(Backup.b64Encode(`data`))))) {
                    b64ok = false
                }
                len____loop2++
            }
            check("base64 round-trip 0..64", b64ok)
            check("base64 rejects bad char", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.b64Decode("ab\$=") } }))
            check("base64 rejects bad length", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.b64Decode("abc") } }))
            check("base64 rejects inner padding", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.b64Decode("a=bc") } }))
            // Round-trip + envelope shape
            var before: Long = System.currentTimeMillis()
            var env: String? = Backup.encrypt(pw, payload, (0).toLong())
            var after: Long = System.currentTimeMillis()
            check("isBackup true", Backup.isBackup(env))
            check("round-trip", (Backup.decrypt(pw, env, after))!!.equals(payload))
            var m: MutableMap<String?, Any?>? = MiniJson.parseObject(env)
            check("envelope format", "icyng-backup".equals((m)!!.`get`("format")))
            check("envelope version", (java.lang.Long.valueOf(1))!!.equals((m)!!.`get`("version")))
            check("envelope kdf", "PBKDF2-HMAC-SHA256".equals((m)!!.`get`("kdf")))
            check("envelope iterations >=210k", (((((m)!!.`get`("iterations")) as Long?))!! >= 210000))
            check("envelope field count", ((m)!!.size == 9))
            check("payload not in envelope", !((env)!!.contains("synthetic")))
            check("password not in envelope", !((env)!!.contains((pw)!!)))
            // Metadata without decrypt
            var meta: Backup.Metadata? = Backup.metadata(env)
            check("metadata created in window", (((meta)!!.createdAtMs >= before) && ((meta)!!.createdAtMs <= after)))
            check("metadata no expiry", ((((meta)!!.expiresAtMs == (0).toLong()) && !((meta)!!.hasExpiry())) && !((meta)!!.isExpired(((java.lang.Long.MAX_VALUE - 1)).toLong()))))
            check("metadata version/iterations", (((meta)!!.version == 1) && ((meta)!!.iterations == Backup.ITERATIONS)))
            // Randomness: same input encrypts differently (salt+iv)
            var env2: String? = Backup.encrypt(pw, payload, (0).toLong())
            var m2: MutableMap<String?, Any?>? = MiniJson.parseObject(env2)
            check("random salt/iv/ciphertext", (((!((env)!!.equals(env2)) && !(((m)!!.`get`("salt"))!!.equals((m2)!!.`get`("salt")))) && !(((m)!!.`get`("iv"))!!.equals((m2)!!.`get`("iv")))) && !(((m)!!.`get`("ciphertext"))!!.equals((m2)!!.`get`("ciphertext")))))
            // Unicode + empty payloads
            var uni: String? = "سلام 🌍 ünïcodé \u0001 tail"
            check("unicode round-trip", (Backup.decrypt(pw, Backup.encrypt(pw, uni), System.currentTimeMillis()))!!.equals(uni))
            check("empty payload round-trip", (Backup.decrypt(pw, Backup.encrypt(pw, ""), System.currentTimeMillis()))!!.isEmpty())
            // Wrong password / tamper all rejected
            check("wrong password rejected", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt("wrong-horse-42", env, after) } }))
            check("empty password rejected", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt("", env, after) } }))
            check("null password rejected", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(null, env, after) } }))
            check("tampered ciphertext rejected", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, tamperField(env, "ciphertext"), after) } }))
            check("tampered salt rejected", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, tamperField(env, "salt"), after) } }))
            check("tampered iv rejected", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, tamperField(env, "iv"), after) } }))
            check("tampered createdAt rejected (AAD)", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, withField(env, "createdAt", (before - 1000)), after) } }))
            check("tampered expiresAt rejected (AAD)", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, withField(env, "expiresAt", (after + 999999)), after) } }))
            // Expiry: valid before, refused at/after expiresAt
            var expires: Long = (System.currentTimeMillis() + 60000)
            var expEnv: String? = Backup.encrypt(pw, payload, expires)
            check("metadata expiry", (((((Backup.metadata(expEnv))!!.expiresAtMs == expires) && (Backup.metadata(expEnv))!!.hasExpiry()) && (Backup.metadata(expEnv))!!.isExpired(expires)) && !((Backup.metadata(expEnv))!!.isExpired((expires - 1)))))
            check("decrypt before expiry ok", (Backup.decrypt(pw, expEnv, (expires - 1)))!!.equals(payload))
            check("decrypt at expiry refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, expEnv, expires) } }))
            check("decrypt after expiry refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, expEnv, (expires + 86400000L)) } }))
            check("expired still isBackup", Backup.isBackup(expEnv))
            check("encrypt past expiry refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.encrypt(pw, payload, 1000L) } }))
            check("encrypt negative expiry refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.encrypt(pw, payload, -(5L)) } }))
            // Password policy + payload caps
            check("short password refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.encrypt("short", payload, (0).toLong()) } }))
            check("9-char password refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.encrypt("123456789", payload, (0).toLong()) } }))
            check("null password encrypt refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.encrypt(null, payload, (0).toLong()) } }))
            check("null payload refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.encrypt(pw, null, (0).toLong()) } }))
            var big: StringBuilder? = StringBuilder()
            var i____loop4: Int = 0
            __loop4@ while ((i____loop4 <= Backup.MAX_PAYLOAD_BYTES)) {
                (big)!!.append('a')
                i____loop4++
            }
            var bigPayload: String? = (big)!!.toString()
            check("oversized payload refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.encrypt(pw, bigPayload, (0).toLong()) } }))
            // Bad format handling
            check("isBackup null/garbage/json", (((((!(Backup.isBackup(null)) && !(Backup.isBackup(""))) && !(Backup.isBackup("hello"))) && !(Backup.isBackup("{}"))) && !(Backup.isBackup("[]"))) && !(Backup.isBackup("{\"format\":\"other\"}"))))
            check("metadata garbage throws", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.metadata("hello") } }))
            check("decrypt garbage throws", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, "hello", after) } }))
            check("wrong format refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, withField(env, "format", "other"), after) } }))
            check("wrong version refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, withField(env, "version", 2L), after) } }))
            check("wrong kdf refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, withField(env, "kdf", "scrypt"), after) } }))
            check("downgraded iterations refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, withField(env, "iterations", 1000L), after) } }))
            check("inflated iterations refused (DoS)", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, withField(env, "iterations", 999999999L), after) } }))
            check("fractional iterations refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, withField(env, "iterations", 600000.0), after) } }))
            check("string iterations refused", throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, withField(env, "iterations", "600000"), after) } }))
            var extra: MutableMap<String?, Any?>? = MiniJson.parseObject(env)
            (extra)!!.put("smuggled", "x")
            check("extra field refused", !(Backup.isBackup(MiniJson.stringify(extra))))
            var missing: MutableMap<String?, Any?>? = MiniJson.parseObject(env)
            (missing)!!.remove("iv")
            check("missing field refused", !(Backup.isBackup(MiniJson.stringify(missing))))
            check("truncated envelope refused", !(Backup.isBackup((env)!!.substring(0, ((env)!!.length / 2)))))
            var huge: StringBuilder? = StringBuilder()
            var i____loop5: Int = 0
            __loop5@ while ((i____loop5 <= Backup.MAX_ENVELOPE_CHARS)) {
                (huge)!!.append('a')
                i____loop5++
            }
            check("oversized envelope refused", (!(Backup.isBackup((huge)!!.toString())) && throwsIae(object : BackupTest.Throwing { override fun run() { Backup.decrypt(pw, (huge)!!.toString(), after) } })))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            (System.out)!!.println((((("BackupTest " + passed) + "/") + ((passed + failed))) + ((if ((failed == 0)) " PASS" else " FAIL"))))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
