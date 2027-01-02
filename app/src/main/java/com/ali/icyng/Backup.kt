package com.ali.icyng

import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Arrays
import java.util.LinkedHashMap
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Password-encrypted backup container (original code, pure Java, no
 * Android dependencies so it is JVM-testable; minSdk is 29).
 *
 * <p>Format v1 is a single JSON envelope:
 * <pre>{"format":"icyng-backup","version":1,"createdAt":&lt;ms&gt;,
 * "expiresAt":&lt;ms, 0 = never&gt;,"kdf":"PBKDF2-HMAC-SHA256",
 * "iterations":600000,"salt":"&lt;base64&gt;","iv":"&lt;base64&gt;",
 * "ciphertext":"&lt;base64&gt;"}</pre>
 *
 * <p>Crypto: AES-256-GCM (128-bit tag) with a key derived by
 * PBKDF2-HMAC-SHA256 ({@link #ITERATIONS} iterations, 16-byte random
 * salt, 12-byte random IV, both from {@link SecureRandom}). Every
 * envelope header field is bound into the GCM additional authenticated
 * data, so tampering with the expiry, iteration count, salt or IV is
 * detected exactly like tampering with the ciphertext. Passwords are
 * encoded as UTF-8 for the KDF.
 *
 * <p>PBKDF2 and Base64 are implemented here instead of using
 * {@code SecretKeyFactory("PBKDF2WithHmacSHA256")} /
 * {@code java.util.Base64}. The hand-rolled versions are kept for
 * format compatibility and JVM purity even though minSdk 29 has
 * both APIs. HMAC-SHA256 and AES-GCM are available on
 *
 * <p>All failures (wrong password, tampering, expiry, malformed or
 * oversized input) throw {@link IllegalArgumentException}; the wrong
 * password and corruption cases are deliberately indistinguishable.
 * Callers must run encrypt/decrypt off the UI thread: the KDF is
 * intentionally expensive.
 */
class Backup {
    private constructor() {
    }
    /** PBKDF2 iterations for newly written backups (OWASP 2023 level). */
    /** Envelopes claiming fewer iterations are refused (downgrade guard). */
    /** Envelopes claiming more iterations are refused (DoS guard). */
    /** Maximum payload size, in UTF-8 bytes. The char bound is
         *  StoreData.MAX_BLOB_CHARS: bytes alone allowed a payload
         *  of 16Mi+ ASCII chars that encrypt wrote happily but
         *  import then refused as corrupt (v2.85), while a multibyte
         *  payload under the char cap legitimately needs >16Mi
         *  bytes, so both bounds are enforced, neither replaces
         *  the other. */
    /** Maximum envelope size accepted by decrypt/isBackup/metadata. */
    // AES-256
    /** Non-secret envelope header, readable without the password. */
    class Metadata {
        @JvmField var version: Int = 0
        @JvmField var createdAtMs: Long = 0L
        /** Expiry time in epoch ms, or 0 for "never expires". */
        @JvmField var expiresAtMs: Long = 0L
        @JvmField var iterations: Int = 0
        internal constructor(version: Int, createdAtMs: Long, expiresAtMs: Long, iterations: Int) {
            this.version = version
            this.createdAtMs = createdAtMs
            this.expiresAtMs = expiresAtMs
            this.iterations = iterations
        }
        open fun hasExpiry(): Boolean {
            return (expiresAtMs != (0).toLong())
        }
        /** True when an expiry is set and {@code nowMs} has reached it. */
        open fun isExpired(nowMs: Long): Boolean {
            return ((expiresAtMs != (0).toLong()) && (nowMs >= expiresAtMs))
        }
    }
    // ------------------------------------------------------------ encrypt
    /** Encrypt with no expiry. See {@link #encrypt(String, String, long)}. */
    /**
         * Encrypt {@code payload} under {@code password}.
         *
         * @param expiresAtMs epoch ms after which decrypt must refuse the
         *                    backup, or 0 for no expiry; a non-zero value in
         *                    the past is rejected
         * @return the JSON envelope string
         * @throws IllegalArgumentException on a short/null password, a null
         *         or oversized payload, or a bad expiry
         */
    // Refuse at export, before writing a file import
    // would reject as corrupt (v2.85).
    // AES-GCM/HMAC are guaranteed on supported platforms; surface
    // any provider failure as a controlled rejection, not a crash
    // type callers do not expect.
    // ------------------------------------------------------------ decrypt
    /** Decrypt, checking expiry against the current time. */
    /**
         * Decrypt an envelope produced by {@link #encrypt}.
         *
         * @throws IllegalArgumentException on wrong password, any tampering,
         *         an expired backup ({@code nowMs} at/after expiresAt), or a
         *         malformed/oversized/unsupported envelope
         */
    // Old/foreign backup over the store cap:
    // fail here with the real reason instead of
    // handing import a payload it must refuse
    // as corrupt (v2.85).
    // AEADBadTagException (wrong password / tampering) and any
    // provider error collapse into one indistinguishable failure.
    // ------------------------------------------------------------- probing
    /**
         * True when {@code text} is a structurally valid v1 backup envelope
         * (right format/version/kdf, sane header, decodable salt/iv/
         * ciphertext). Says nothing about the password or expiry; never
         * throws.
         */
    /**
         * Read the non-secret header (created/expires/iterations) without
         * decrypting.
         *
         * @throws IllegalArgumentException when {@code text} is not a valid
         *         backup envelope (check with {@link #isBackup} first)
         */
    /**
         * A backup must never restore the explicit-UI-choice marker
         * for dns_inside=0 (Profile.USER_DNS_OUTSIDE_KEY): restoring
         * is an import, not the user turning the switch off, so DNS
         * returns inside the tunnel until chosen again in the UI
         * (audit v2.42). Applied on encrypt (new backups never carry
         * it) and on decrypt (old/forged backups cannot smuggle it).
         * Non-JSON payloads and payloads without the marker are
         * returned byte-identical; link strings inside the payload
         * are scrubbed of the marker query param too.
         */
    /**
         * Export side of the same strip (v2.85): subscription
         * credential headers and the allow-insecure-http opt-in
         * are dropped by sanitizeBackupImport on restore, so
         * carrying them in the backup file only exposes secrets
         * that can never come back. They are removed here, at
         * encrypt time only — decrypt deliberately keeps them so
         * an old/foreign backup still gets its dropped-headers /
         * insecure-reset counts disclosed in the import preview.
         */
    // No literal-substring gate (audit v2.71): a unicode-escaped
    // key decodes to the marker without "user" ever appearing
    // in the encoded payload.
    // Only a subscription record (it carries "url")
    // loses its headers/opt-in; a profile param that
    // happens to share the name is user data.
    // No "user" substring gate (v2.85): a
    // percent-encoded marker key
    // (?%75ser_dns_outside=1) contains no
    // "user" yet scrubUserAllowFromLink
    // decodes and removes it; the map branch
    // previously skipped exactly those links
    // while the list branch scrubbed them.
    /** Consent markers out of a link string: DNS-outside and
         *  allow-insecure via Profile, scan-fresh (v2.85) via
         *  StoreData — none of them is a UI choice on restore. */
    // -------------------------------------------------------------- parsing
    internal class Parsed {
        internal @JvmField var meta: Backup.Metadata? = null
        internal @JvmField var saltB64: String? = null
        internal @JvmField var ivB64: String? = null
        internal @JvmField var salt: ByteArray? = null
        internal @JvmField var iv: ByteArray? = null
        internal @JvmField var ciphertext: ByteArray? = null
    }
    companion object {
        const val FORMAT: String = "icyng-backup"
        const val VERSION: Int = 1
        const val KDF: String = "PBKDF2-HMAC-SHA256"
        const val ITERATIONS: Int = 600000
        const val MIN_ITERATIONS: Int = 210000
        const val MAX_ITERATIONS: Int = 2000000
        const val MIN_PASSWORD_LENGTH: Int = 10
        const val MAX_PAYLOAD_BYTES: Int = ((20 * 1024) * 1024)
        const val MAX_ENVELOPE_CHARS: Int = 30000000
        private const val SALT_BYTES: Int = 16
        private const val IV_BYTES: Int = 12
        private const val KEY_BYTES: Int = 32
        private const val TAG_BITS: Int = 128
        private const val TAG_BYTES: Int = (TAG_BITS / 8)
        @JvmStatic fun encrypt(password: String?, payload: String?): String? {
            return encrypt(password, payload, 0L)
        }
        @JvmStatic fun encrypt(password: String?, payload: String?, expiresAtMs: Long): String? {
            if (((password == null) || ((password)!!.codePointCount(0, (password)!!.length) < MIN_PASSWORD_LENGTH))) {
                throw IllegalArgumentException((("password must be at least " + MIN_PASSWORD_LENGTH) + " characters"))
            }
            if ((payload == null)) {
                throw IllegalArgumentException("null payload")
            }
            if ((expiresAtMs < (0).toLong())) {
                throw IllegalArgumentException("negative expiry")
            }
            var createdAtMs: Long = System.currentTimeMillis()
            if (((expiresAtMs != (0).toLong()) && (expiresAtMs <= createdAtMs))) {
                throw IllegalArgumentException("expiry is in the past")
            }
            // Over-cap payload (audit v3.02): refuse instead of
            // writing a backup whose lists import would cut
            // while export reported success.
            run {
                var root: MutableMap<String?, Any?>? = null
                try {
                    root = MiniJson.parseObject(payload)
                } catch (ignored: RuntimeException) {
                    // Non-JSON payload: existing size bounds apply.
                }
                if (root != null) {
                    fun listSize(k: String): Int {
                        var v: Any? = (root)!!.get(k)
                        return if (v is MutableList<*>) v.size else 0
                    }
                    if (listSize("profiles") > StoreData.MAX_PROFILES
                        || listSize("subscriptions") > StoreData.MAX_SUBSCRIPTIONS
                        || listSize("rules") > StoreData.MAX_RULES
                        || listSize("freeProfiles") > StoreData.MAX_FREE) {
                        throw IllegalArgumentException(
                            "backup payload over record cap")
                    }
                    var st: Any? = (root)!!.get("settings")
                    if (st is MutableMap<*, *> && st.size > 300) {
                        throw IllegalArgumentException(
                            "backup payload over settings cap")
                    }
                    var pa: Any? = (root)!!.get("perApp")
                    if (pa is MutableMap<*, *>) {
                        var pkgs: Any? = pa.get("packages")
                        if (pkgs is MutableList<*> && pkgs.size > 500) {
                            throw IllegalArgumentException(
                                "backup payload over per-app cap")
                        }
                    }
                }
            }
            var stripped: String? = stripBackupExport(payload)
            if (((stripped)!!.length > StoreData.MAX_BLOB_CHARS)) {
                throw IllegalArgumentException("payload too large for store")
            }
            var plain: ByteArray? = (stripped)!!.toByteArray(StandardCharsets.UTF_8)
            if (((plain)!!.size > MAX_PAYLOAD_BYTES)) {
                throw IllegalArgumentException("payload too large")
            }
            var rnd: SecureRandom? = SecureRandom()
            var salt: ByteArray? = ByteArray(SALT_BYTES)
            var iv: ByteArray? = ByteArray(IV_BYTES)
            (rnd)!!.nextBytes(salt)
            (rnd)!!.nextBytes(iv)
            var saltB64: String? = b64Encode(salt)
            var ivB64: String? = b64Encode(iv)
            var key: ByteArray? = deriveKey(password, salt, ITERATIONS)
            try {
                var cipher: Cipher? = Cipher.getInstance("AES/GCM/NoPadding")
                (cipher)!!.`init`(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, iv))
                (cipher)!!.updateAAD(aad(createdAtMs, expiresAtMs, ITERATIONS, saltB64, ivB64))
                var ct: ByteArray? = (cipher)!!.doFinal(plain)
                var env: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
                (env)!!.put("format", FORMAT)
                (env)!!.put("version", (VERSION).toLong())
                (env)!!.put("createdAt", createdAtMs)
                (env)!!.put("expiresAt", expiresAtMs)
                (env)!!.put("kdf", KDF)
                (env)!!.put("iterations", (ITERATIONS).toLong())
                (env)!!.put("salt", saltB64)
                (env)!!.put("iv", ivB64)
                (env)!!.put("ciphertext", b64Encode(ct))
                return MiniJson.stringify(env)
            } catch (e: IllegalArgumentException) {
                throw (e)!!
            } catch (e: Exception) {
                throw IllegalArgumentException(("encryption failed: " + (e)!!.message))
            } finally {
                Arrays.fill(key, (0).toByte())
                Arrays.fill(plain, (0).toByte())
            }
        }
        @JvmStatic fun decrypt(password: String?, envelope: String?): String? {
            return decrypt(password, envelope, System.currentTimeMillis())
        }
        @JvmStatic fun decrypt(password: String?, envelope: String?, nowMs: Long): String? {
            if (((password == null) || (password)!!.isEmpty())) {
                throw IllegalArgumentException("empty password")
            }
            var p: Backup.Parsed? = parse(envelope)
            if (((p)!!.meta)!!.isExpired(nowMs)) {
                throw IllegalArgumentException("backup expired")
            }
            var key: ByteArray? = deriveKey(password, (p)!!.salt, ((p)!!.meta)!!.iterations)
            try {
                var cipher: Cipher? = Cipher.getInstance("AES/GCM/NoPadding")
                (cipher)!!.`init`(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, (p)!!.iv))
                (cipher)!!.updateAAD(aad(((p)!!.meta)!!.createdAtMs, ((p)!!.meta)!!.expiresAtMs, ((p)!!.meta)!!.iterations, (p)!!.saltB64, (p)!!.ivB64))
                var plain: ByteArray? = (cipher)!!.doFinal((p)!!.ciphertext)
                try {
                    var `out`: String? = stripDnsOutsideProvenance(String((plain)!!, StandardCharsets.UTF_8))
                    if (((`out`)!!.length > StoreData.MAX_BLOB_CHARS)) {
                        throw IllegalArgumentException("backup payload too large for store")
                    }
                    return `out`
                } finally {
                    Arrays.fill(plain, (0).toByte())
                }
            } catch (e: IllegalArgumentException) {
                throw (e)!!
            } catch (e: Exception) {
                throw IllegalArgumentException("wrong password or corrupted backup")
            } finally {
                Arrays.fill(key, (0).toByte())
            }
        }
        @JvmStatic fun isBackup(text: String?): Boolean {
            try {
                parse(text)
                return true
            } catch (e: RuntimeException) {
                return false
            }
        }
        @JvmStatic fun metadata(text: String?): Backup.Metadata? {
            return (parse(text))!!.meta
        }
        internal @JvmStatic fun stripDnsOutsideProvenance(payload: String?): String? {
            return stripPayload(payload, false)
        }
        /** Export envelope must decrypt to the STRIPPED payload
         *  (credential headers/insecure HTTP removed), not the
         *  original; comparing to original always failed when
         *  stripped fields existed (F12). */
        @JvmStatic fun verifyExportRoundtrip(password: String?, envelope: String?, payload: String?): Boolean {
            return try {
                var dec = decrypt(password, envelope, System.currentTimeMillis())
                dec != null && dec == stripBackupExport(payload) && !StoreData.isCorrupt(dec)
            } catch (e: Throwable) { false }
        }
        internal @JvmStatic fun stripBackupExport(payload: String?): String? {
            return stripPayload(payload, true)
        }
        private @JvmStatic fun stripPayload(payload: String?, exportSecrets: Boolean): String? {
            if ((payload == null)) {
                return payload
            }
            var root: Any? = null
            try {
                root = MiniJson.parse(payload)
            } catch (e: RuntimeException) {
                return payload
            }
            if (!(stripMarkerNode(root, exportSecrets))) {
                return payload
            }
            return MiniJson.stringify(root)
        }
        private @JvmStatic fun stripMarkerNode(node: Any?, exportSecrets: Boolean): Boolean {
            var changed: Boolean = false
            if ((node is MutableMap<*, *>)) {
                var m: MutableMap<String?, Any?>? = ((node) as MutableMap<String?, Any?>?)
                var subRecord: Boolean = (exportSecrets && (m)!!.containsKey("url"))
                var it: MutableIterator<MutableMap.MutableEntry<String?, Any?>?>? = ((m)!!.entries)!!.iterator()
                __loop1@ while ((it)!!.hasNext()) {
                    var e: MutableMap.MutableEntry<String?, Any?>? = (it)!!.next()
                    if (((Profile.isUserDnsOutsideKey((e)!!.key) || Profile.isUserAllowInsecureKey((e)!!.key)) || Profile.isScanFreshKey((e)!!.key))) {
                        (it)!!.remove()
                        changed = true
                        continue@__loop1
                    }
                    var v: Any? = (e)!!.value
                    if ((((subRecord && "customHeaders".equals((e)!!.key)) && (v != null)) && (!(((v is MutableMap<*, *>) && (((v) as MutableMap<*, *>?))!!.isEmpty()))))) {
                        (it)!!.remove()
                        changed = true
                        continue@__loop1
                    }
                    if (((subRecord && "allowInsecureHttp".equals((e)!!.key)) && !((java.lang.Boolean.FALSE)!!.equals(v)))) {
                        (it)!!.remove()
                        changed = true
                        continue@__loop1
                    }
                    if ("rawConfig".equals((e)!!.key, true)) {
                        // JSON document, not a URL (audit P2):
                        // scrub inside it, never query-scrub it.
                        // QA vc30600: unsanitizable, non-string or
                        // case-variant rawConfig is dropped, never
                        // kept verbatim (embedded keys leaked).
                        var clean: String? = if ("rawConfig".equals((e)!!.key) && v is String)
                            StoreData.sanitizeRawConfig306(v) else null
                        if (clean == null) {
                            (it)!!.remove()
                            changed = true
                            continue@__loop1
                        }
                        if (!clean.equals(v)) {
                            (e)!!.setValue(clean)
                            changed = true
                        }
                    } else if (((v is String) && (((v) as String?))!!.contains("://"))) {
                        var scrubbed: String? = scrubLink(((v) as String?))
                        if (!((scrubbed)!!.equals(v))) {
                            (e)!!.setValue(scrubbed)
                            changed = true
                        }
                    } else {
                        changed = (changed or stripMarkerNode(v, exportSecrets))
                    }
                }
            } else if ((node is MutableList<*>)) {
                var list: MutableList<Any?>? = ((node) as MutableList<Any?>?)
                var idx____loop2: Int = 0
                __loop2@ while ((idx____loop2 < (list)!!.size)) {
                    var v: Any? = (list)!!.`get`(idx____loop2)
                    if (((v is String) && (((v) as String?))!!.contains("://"))) {
                        var scrubbed: String? = scrubLink(((v) as String?))
                        if (!((scrubbed)!!.equals(v))) {
                            (list)!!.`set`(idx____loop2, scrubbed)
                            changed = true
                        }
                    } else {
                        changed = (changed or stripMarkerNode(v, exportSecrets))
                    }
                    idx____loop2++
                }
            }
            return changed
        }
        private @JvmStatic fun scrubLink(link: String?): String? {
            return StoreData.scrubScanFreshFromLink(Profile.scrubUserAllowFromLink(link))
        }
        private @JvmStatic fun parse(text: String?): Backup.Parsed? {
            if ((text == null)) {
                throw IllegalArgumentException("null backup")
            }
            if (((text)!!.length > MAX_ENVELOPE_CHARS)) {
                throw IllegalArgumentException("backup too large")
            }
            var env: MutableMap<String?, Any?>? = MiniJson.parseObject((text)!!.trim { it <= ' ' })
            // Exact v1 field set: unknown fields are refused so nothing can
            // be smuggled past the AAD binding.
            if ((((((((((((env)!!.size != 9) || !((env)!!.containsKey("format"))) || !((env)!!.containsKey("version"))) || !((env)!!.containsKey("createdAt"))) || !((env)!!.containsKey("expiresAt"))) || !((env)!!.containsKey("kdf"))) || !((env)!!.containsKey("iterations"))) || !((env)!!.containsKey("salt"))) || !((env)!!.containsKey("iv"))) || !((env)!!.containsKey("ciphertext")))) {
                throw IllegalArgumentException("bad backup fields")
            }
            if (!((FORMAT)!!.equals((env)!!.`get`("format")))) {
                throw IllegalArgumentException("not an icyng backup")
            }
            var version: Long = requireLong(env, "version")
            if ((version != (VERSION).toLong())) {
                throw IllegalArgumentException(("unsupported backup version " + version))
            }
            if (!((KDF)!!.equals((env)!!.`get`("kdf")))) {
                throw IllegalArgumentException("unsupported backup kdf")
            }
            var createdAt: Long = requireLong(env, "createdAt")
            var expiresAt: Long = requireLong(env, "expiresAt")
            var iterations: Long = requireLong(env, "iterations")
            if (((createdAt < (0).toLong()) || (expiresAt < (0).toLong()))) {
                throw IllegalArgumentException("bad backup timestamps")
            }
            if (((iterations < (MIN_ITERATIONS).toLong()) || (iterations > (MAX_ITERATIONS).toLong()))) {
                throw IllegalArgumentException("bad backup iterations")
            }
            var p: Backup.Parsed? = Backup.Parsed()
            (p)!!.meta = Backup.Metadata(VERSION, createdAt, expiresAt, (iterations).toInt())
            (p)!!.saltB64 = requireString(env, "salt")
            (p)!!.ivB64 = requireString(env, "iv")
            var ctB64: String? = requireString(env, "ciphertext")
            (p)!!.salt = b64Decode((p)!!.saltB64)
            (p)!!.iv = b64Decode((p)!!.ivB64)
            (p)!!.ciphertext = b64Decode(ctB64)
            if (((((p)!!.salt)!!.size < 16) || (((p)!!.salt)!!.size > 32))) {
                throw IllegalArgumentException("bad backup salt")
            }
            if ((((p)!!.iv)!!.size != IV_BYTES)) {
                throw IllegalArgumentException("bad backup iv")
            }
            if (((((p)!!.ciphertext)!!.size < TAG_BYTES) || (((p)!!.ciphertext)!!.size > (MAX_PAYLOAD_BYTES + TAG_BYTES)))) {
                throw IllegalArgumentException("bad backup ciphertext size")
            }
            // Canonical Base64 only: rejects padding-bit malleability.
            if (((!((b64Encode((p)!!.salt))!!.equals((p)!!.saltB64)) || !((b64Encode((p)!!.iv))!!.equals((p)!!.ivB64))) || !((b64Encode((p)!!.ciphertext))!!.equals(ctB64)))) {
                throw IllegalArgumentException("non-canonical base64 in backup")
            }
            return p
        }
        private @JvmStatic fun requireLong(env: MutableMap<String?, Any?>?, key: String?): Long {
            var v: Any? = (env)!!.`get`(key)
            // MiniJson yields Long for integers, Double for fractions; only
            // true integers are accepted so "1e3"/"600000.0" cannot alias.
            if (!((v is Long))) {
                throw IllegalArgumentException(("bad backup field " + key))
            }
            return (((v) as Long?))!!
        }
        private @JvmStatic fun requireString(env: MutableMap<String?, Any?>?, key: String?): String? {
            var v: Any? = (env)!!.`get`(key)
            if (!((v is String))) {
                throw IllegalArgumentException(("bad backup field " + key))
            }
            return ((v) as String?)
        }
        /** Header binding: any header edit breaks GCM authentication. */
        private @JvmStatic fun aad(createdAtMs: Long, expiresAtMs: Long, iterations: Int, saltB64: String?, ivB64: String?): ByteArray? {
            var s: String? = ((((((((((((((FORMAT + "|") + VERSION) + "|") + createdAtMs) + "|") + expiresAtMs) + "|") + KDF) + "|") + iterations) + "|") + saltB64) + "|") + ivB64)
            return (s)!!.toByteArray(StandardCharsets.UTF_8)
        }
        // ----------------------------------------------------------------- kdf
        /**
             * PBKDF2-HMAC-SHA256, 32-byte output (single block), password as
             * UTF-8. Package-private for RFC-vector tests.
             */
        internal @JvmStatic fun deriveKey(password: String?, salt: ByteArray?, iterations: Int): ByteArray? {
            var pw: ByteArray? = (password)!!.toByteArray(StandardCharsets.UTF_8)
            try {
                var mac: Mac? = Mac.getInstance("HmacSHA256")
                (mac)!!.`init`(SecretKeySpec(pw, "HmacSHA256"))
                var first: ByteArray? = Arrays.copyOf(salt, ((salt)!!.size + 4))
                (first)!![((salt)!!.size + 3)] = (1).toByte()
                // block index INT32BE(1)
                var u: ByteArray? = (mac)!!.doFinal(first)
                var `out`: ByteArray? = (u)!!.clone()
                var i____loop3: Int = 1
                __loop3@ while ((i____loop3 < iterations)) {
                    u = (mac)!!.doFinal(u)
                    var j____loop4: Int = 0
                    __loop4@ while ((j____loop4 < (out)!!.size)) {
                        (`out`)!![j____loop4] = ((((`out`)!![j____loop4]).toInt() xor ((u)!![j____loop4]).toInt())).toByte()
                        j____loop4++
                    }
                    i____loop3++
                }
                return `out`
            } catch (e: Exception) {
                throw IllegalArgumentException(("key derivation failed: " + (e)!!.message))
            } finally {
                Arrays.fill(pw, (0).toByte())
            }
        }
        // -------------------------------------------------------------- base64
        // Strict RFC 4648 standard alphabet with padding; own codec because
        // java.util.Base64 is Android API 26+ and minSdk is 24.
        private val B64: CharArray? = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray()
        internal @JvmStatic fun b64Encode(`data`: ByteArray?): String? {
            var sb: StringBuilder? = StringBuilder((((((data)!!.size + 2)) / 3) * 4))
            var i____loop5: Int = 0
            __loop5@ while ((i____loop5 < (data)!!.size)) {
                var b0: Int = (((`data`)!![i____loop5]).toInt() and 0xff)
                var b1: Int = (if (((i____loop5 + 1) < (data)!!.size)) (((`data`)!![(i____loop5 + 1)]).toInt() and 0xff) else 0)
                var b2: Int = (if (((i____loop5 + 2) < (data)!!.size)) (((`data`)!![(i____loop5 + 2)]).toInt() and 0xff) else 0)
                (sb)!!.append((B64)!![(b0 shr 2)])
                (sb)!!.append((B64)!![((((b0 and 3)) shl 4) or (b1 shr 4))])
                (sb)!!.append((if (((i____loop5 + 1) < (data)!!.size)) (B64)!![((((b1 and 15)) shl 2) or (b2 shr 6))] else '='))
                (sb)!!.append((if (((i____loop5 + 2) < (data)!!.size)) (B64)!![(b2 and 63)] else '='))
                i____loop5 = (i____loop5 + 3)
            }
            return (sb)!!.toString()
        }
        internal @JvmStatic fun b64Decode(s: String?): ByteArray? {
            if (((s == null) || (((s)!!.length % 4) != 0))) {
                throw IllegalArgumentException("bad base64 length")
            }
            var pad: Int = 0
            if ((s)!!.endsWith("==")) {
                pad = 2
            } else if ((s)!!.endsWith("=")) {
                pad = 1
            }
            var `out`: ByteArray? = ByteArray(((((s)!!.length / 4) * 3) - pad))
            var o: Int = 0
            var i____loop6: Int = 0
            __loop6@ while ((i____loop6 < (s)!!.length)) {
                var v: IntArray? = IntArray(4)
                var j____loop7: Int = 0
                __loop7@ while ((j____loop7 < 4)) {
                    var c: Char = (s)!![(i____loop6 + j____loop7)]
                    if ((c == '=')) {
                        if (((i____loop6 + j____loop7) < ((s)!!.length - pad))) {
                            throw IllegalArgumentException("bad base64 padding")
                        }
                        (v)!![j____loop7] = 0
                    } else {
                        (v)!![j____loop7] = b64Value(c)
                    }
                    j____loop7++
                }
                var triple: Int = (((((v)!![0] shl 18) or ((v)!![1] shl 12)) or ((v)!![2] shl 6)) or (v)!![3])
                if ((o < (out)!!.size)) {
                    (`out`)!![o++] = ((triple shr 16)).toByte()
                }
                if ((o < (out)!!.size)) {
                    (`out`)!![o++] = ((triple shr 8)).toByte()
                }
                if ((o < (out)!!.size)) {
                    (`out`)!![o++] = (triple).toByte()
                }
                i____loop6 = (i____loop6 + 4)
            }
            return `out`
        }
        private @JvmStatic fun b64Value(c: Char): Int {
            if (((c >= 'A') && (c <= 'Z'))) {
                return ((c).toInt() - ('A').toInt())
            }
            if (((c >= 'a') && (c <= 'z'))) {
                return (((c).toInt() - ('a').toInt()) + 26)
            }
            if (((c >= '0') && (c <= '9'))) {
                return (((c).toInt() - ('0').toInt()) + 52)
            }
            if ((c == '+')) {
                return 62
            }
            if ((c == '/')) {
                return 63
            }
            throw IllegalArgumentException("bad base64 character")
        }
    }
}
