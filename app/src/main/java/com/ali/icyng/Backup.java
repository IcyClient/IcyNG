package com.ali.icyng;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Password-encrypted backup container (original code, pure Java, no
 * Android dependencies so it is JVM-testable and works on minSdk 24).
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
 * {@code java.util.Base64}, which only exist on Android API 26+ while
 * the app supports API 24. HMAC-SHA256 and AES-GCM are available on
 * every supported API level.
 *
 * <p>All failures (wrong password, tampering, expiry, malformed or
 * oversized input) throw {@link IllegalArgumentException}; the wrong
 * password and corruption cases are deliberately indistinguishable.
 * Callers must run encrypt/decrypt off the UI thread: the KDF is
 * intentionally expensive.
 */
public final class Backup {
    private Backup() {}

    public static final String FORMAT = "icyng-backup";
    public static final int VERSION = 1;
    public static final String KDF = "PBKDF2-HMAC-SHA256";

    /** PBKDF2 iterations for newly written backups (OWASP 2023 level). */
    public static final int ITERATIONS = 600_000;
    /** Envelopes claiming fewer iterations are refused (downgrade guard). */
    public static final int MIN_ITERATIONS = 210_000;
    /** Envelopes claiming more iterations are refused (DoS guard). */
    public static final int MAX_ITERATIONS = 2_000_000;

    public static final int MIN_PASSWORD_LENGTH = 10;
    /** Maximum payload size, in UTF-8 bytes. */
    public static final int MAX_PAYLOAD_BYTES = 4 * 1024 * 1024;
    /** Maximum envelope size accepted by decrypt/isBackup/metadata. */
    public static final int MAX_ENVELOPE_CHARS = 6_000_000;

    private static final int SALT_BYTES = 16;
    private static final int IV_BYTES = 12;
    private static final int KEY_BYTES = 32;   // AES-256
    private static final int TAG_BITS = 128;
    private static final int TAG_BYTES = TAG_BITS / 8;

    /** Non-secret envelope header, readable without the password. */
    public static final class Metadata {
        public final int version;
        public final long createdAtMs;
        /** Expiry time in epoch ms, or 0 for "never expires". */
        public final long expiresAtMs;
        public final int iterations;

        Metadata(int version, long createdAtMs, long expiresAtMs, int iterations) {
            this.version = version;
            this.createdAtMs = createdAtMs;
            this.expiresAtMs = expiresAtMs;
            this.iterations = iterations;
        }

        public boolean hasExpiry() { return expiresAtMs != 0; }

        /** True when an expiry is set and {@code nowMs} has reached it. */
        public boolean isExpired(long nowMs) {
            return expiresAtMs != 0 && nowMs >= expiresAtMs;
        }
    }

    // ------------------------------------------------------------ encrypt

    /** Encrypt with no expiry. See {@link #encrypt(String, String, long)}. */
    public static String encrypt(String password, String payload) {
        return encrypt(password, payload, 0L);
    }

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
    public static String encrypt(String password, String payload, long expiresAtMs) {
        if (password == null || password.codePointCount(0, password.length()) < MIN_PASSWORD_LENGTH) {
            throw new IllegalArgumentException(
                    "password must be at least " + MIN_PASSWORD_LENGTH + " characters");
        }
        if (payload == null) throw new IllegalArgumentException("null payload");
        if (expiresAtMs < 0) throw new IllegalArgumentException("negative expiry");
        long createdAtMs = System.currentTimeMillis();
        if (expiresAtMs != 0 && expiresAtMs <= createdAtMs) {
            throw new IllegalArgumentException("expiry is in the past");
        }
        byte[] plain = stripDnsOutsideProvenance(payload)
                .getBytes(StandardCharsets.UTF_8);
        if (plain.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("payload too large");
        }
        SecureRandom rnd = new SecureRandom();
        byte[] salt = new byte[SALT_BYTES];
        byte[] iv = new byte[IV_BYTES];
        rnd.nextBytes(salt);
        rnd.nextBytes(iv);
        String saltB64 = b64Encode(salt);
        String ivB64 = b64Encode(iv);
        byte[] key = deriveKey(password, salt, ITERATIONS);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad(createdAtMs, expiresAtMs, ITERATIONS, saltB64, ivB64));
            byte[] ct = cipher.doFinal(plain);
            Map<String, Object> env = new LinkedHashMap<>();
            env.put("format", FORMAT);
            env.put("version", (long) VERSION);
            env.put("createdAt", createdAtMs);
            env.put("expiresAt", expiresAtMs);
            env.put("kdf", KDF);
            env.put("iterations", (long) ITERATIONS);
            env.put("salt", saltB64);
            env.put("iv", ivB64);
            env.put("ciphertext", b64Encode(ct));
            return MiniJson.stringify(env);
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            // AES-GCM/HMAC are guaranteed on supported platforms; surface
            // any provider failure as a controlled rejection, not a crash
            // type callers do not expect.
            throw new IllegalArgumentException("encryption failed: " + e.getMessage());
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(plain, (byte) 0);
        }
    }

    // ------------------------------------------------------------ decrypt

    /** Decrypt, checking expiry against the current time. */
    public static String decrypt(String password, String envelope) {
        return decrypt(password, envelope, System.currentTimeMillis());
    }

    /**
     * Decrypt an envelope produced by {@link #encrypt}.
     *
     * @throws IllegalArgumentException on wrong password, any tampering,
     *         an expired backup ({@code nowMs} at/after expiresAt), or a
     *         malformed/oversized/unsupported envelope
     */
    public static String decrypt(String password, String envelope, long nowMs) {
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException("empty password");
        }
        Parsed p = parse(envelope);
        if (p.meta.isExpired(nowMs)) {
            throw new IllegalArgumentException("backup expired");
        }
        byte[] key = deriveKey(password, p.salt, p.meta.iterations);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(TAG_BITS, p.iv));
            cipher.updateAAD(aad(p.meta.createdAtMs, p.meta.expiresAtMs,
                    p.meta.iterations, p.saltB64, p.ivB64));
            byte[] plain = cipher.doFinal(p.ciphertext);
            try {
                return stripDnsOutsideProvenance(
                        new String(plain, StandardCharsets.UTF_8));
            } finally {
                Arrays.fill(plain, (byte) 0);
            }
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            // AEADBadTagException (wrong password / tampering) and any
            // provider error collapse into one indistinguishable failure.
            throw new IllegalArgumentException("wrong password or corrupted backup");
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    // ------------------------------------------------------------- probing

    /**
     * True when {@code text} is a structurally valid v1 backup envelope
     * (right format/version/kdf, sane header, decodable salt/iv/
     * ciphertext). Says nothing about the password or expiry; never
     * throws.
     */
    public static boolean isBackup(String text) {
        try {
            parse(text);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * Read the non-secret header (created/expires/iterations) without
     * decrypting.
     *
     * @throws IllegalArgumentException when {@code text} is not a valid
     *         backup envelope (check with {@link #isBackup} first)
     */
    public static Metadata metadata(String text) {
        return parse(text).meta;
    }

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
    static String stripDnsOutsideProvenance(String payload) {
        if (payload == null
                || !payload.toLowerCase(java.util.Locale.ROOT)
                        .contains("user")) {
            return payload;
        }
        Object root;
        try { root = MiniJson.parse(payload); }
        catch (RuntimeException e) { return payload; }
        if (!stripMarkerNode(root)) return payload;
        return MiniJson.stringify(root);
    }

    private static boolean stripMarkerNode(Object node) {
        boolean changed = false;
        if (node instanceof Map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> m = (Map<String, Object>) node;
            java.util.Iterator<Map.Entry<String, Object>> it =
                    m.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<String, Object> e = it.next();
                if (Profile.isUserDnsOutsideKey(e.getKey())) {
                    it.remove(); changed = true; continue;
                }
                Object v = e.getValue();
                if (v instanceof String
                        && ((String) v).contains("://")
                        && ((String) v).toLowerCase(
                                java.util.Locale.ROOT).contains("user")) {
                    String scrubbed =
                            Profile.scrubUserAllowFromLink((String) v);
                    if (!scrubbed.equals(v)) {
                        e.setValue(scrubbed); changed = true;
                    }
                } else {
                    changed |= stripMarkerNode(v);
                }
            }
        } else if (node instanceof java.util.List) {
            for (Object v : (java.util.List<?>) node) {
                changed |= stripMarkerNode(v);
            }
        }
        return changed;
    }

    // -------------------------------------------------------------- parsing

    private static final class Parsed {
        Metadata meta;
        String saltB64;
        String ivB64;
        byte[] salt;
        byte[] iv;
        byte[] ciphertext;
    }

    private static Parsed parse(String text) {
        if (text == null) throw new IllegalArgumentException("null backup");
        if (text.length() > MAX_ENVELOPE_CHARS) {
            throw new IllegalArgumentException("backup too large");
        }
        Map<String, Object> env = MiniJson.parseObject(text.trim());
        // Exact v1 field set: unknown fields are refused so nothing can
        // be smuggled past the AAD binding.
        if (env.size() != 9
                || !env.containsKey("format") || !env.containsKey("version")
                || !env.containsKey("createdAt") || !env.containsKey("expiresAt")
                || !env.containsKey("kdf") || !env.containsKey("iterations")
                || !env.containsKey("salt") || !env.containsKey("iv")
                || !env.containsKey("ciphertext")) {
            throw new IllegalArgumentException("bad backup fields");
        }
        if (!FORMAT.equals(env.get("format"))) {
            throw new IllegalArgumentException("not an icyng backup");
        }
        long version = requireLong(env, "version");
        if (version != VERSION) {
            throw new IllegalArgumentException("unsupported backup version " + version);
        }
        if (!KDF.equals(env.get("kdf"))) {
            throw new IllegalArgumentException("unsupported backup kdf");
        }
        long createdAt = requireLong(env, "createdAt");
        long expiresAt = requireLong(env, "expiresAt");
        long iterations = requireLong(env, "iterations");
        if (createdAt < 0 || expiresAt < 0) {
            throw new IllegalArgumentException("bad backup timestamps");
        }
        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw new IllegalArgumentException("bad backup iterations");
        }
        Parsed p = new Parsed();
        p.meta = new Metadata(VERSION, createdAt, expiresAt, (int) iterations);
        p.saltB64 = requireString(env, "salt");
        p.ivB64 = requireString(env, "iv");
        String ctB64 = requireString(env, "ciphertext");
        p.salt = b64Decode(p.saltB64);
        p.iv = b64Decode(p.ivB64);
        p.ciphertext = b64Decode(ctB64);
        if (p.salt.length < 16 || p.salt.length > 32) {
            throw new IllegalArgumentException("bad backup salt");
        }
        if (p.iv.length != IV_BYTES) {
            throw new IllegalArgumentException("bad backup iv");
        }
        if (p.ciphertext.length < TAG_BYTES
                || p.ciphertext.length > MAX_PAYLOAD_BYTES + TAG_BYTES) {
            throw new IllegalArgumentException("bad backup ciphertext size");
        }
        // Canonical Base64 only: rejects padding-bit malleability.
        if (!b64Encode(p.salt).equals(p.saltB64)
                || !b64Encode(p.iv).equals(p.ivB64)
                || !b64Encode(p.ciphertext).equals(ctB64)) {
            throw new IllegalArgumentException("non-canonical base64 in backup");
        }
        return p;
    }

    private static long requireLong(Map<String, Object> env, String key) {
        Object v = env.get(key);
        // MiniJson yields Long for integers, Double for fractions; only
        // true integers are accepted so "1e3"/"600000.0" cannot alias.
        if (!(v instanceof Long)) {
            throw new IllegalArgumentException("bad backup field " + key);
        }
        return (Long) v;
    }

    private static String requireString(Map<String, Object> env, String key) {
        Object v = env.get(key);
        if (!(v instanceof String)) {
            throw new IllegalArgumentException("bad backup field " + key);
        }
        return (String) v;
    }

    /** Header binding: any header edit breaks GCM authentication. */
    private static byte[] aad(long createdAtMs, long expiresAtMs, int iterations,
                              String saltB64, String ivB64) {
        String s = FORMAT + "|" + VERSION + "|" + createdAtMs + "|" + expiresAtMs
                + "|" + KDF + "|" + iterations + "|" + saltB64 + "|" + ivB64;
        return s.getBytes(StandardCharsets.UTF_8);
    }

    // ----------------------------------------------------------------- kdf

    /**
     * PBKDF2-HMAC-SHA256, 32-byte output (single block), password as
     * UTF-8. Package-private for RFC-vector tests.
     */
    static byte[] deriveKey(String password, byte[] salt, int iterations) {
        byte[] pw = password.getBytes(StandardCharsets.UTF_8);
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(pw, "HmacSHA256"));
            byte[] first = Arrays.copyOf(salt, salt.length + 4);
            first[salt.length + 3] = 1; // block index INT32BE(1)
            byte[] u = mac.doFinal(first);
            byte[] out = u.clone();
            for (int i = 1; i < iterations; i++) {
                u = mac.doFinal(u);
                for (int j = 0; j < out.length; j++) out[j] ^= u[j];
            }
            return out;
        } catch (Exception e) {
            throw new IllegalArgumentException("key derivation failed: " + e.getMessage());
        } finally {
            Arrays.fill(pw, (byte) 0);
        }
    }

    // -------------------------------------------------------------- base64
    // Strict RFC 4648 standard alphabet with padding; own codec because
    // java.util.Base64 is Android API 26+ and minSdk is 24.

    private static final char[] B64 =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();

    static String b64Encode(byte[] data) {
        StringBuilder sb = new StringBuilder(((data.length + 2) / 3) * 4);
        for (int i = 0; i < data.length; i += 3) {
            int b0 = data[i] & 0xff;
            int b1 = i + 1 < data.length ? data[i + 1] & 0xff : 0;
            int b2 = i + 2 < data.length ? data[i + 2] & 0xff : 0;
            sb.append(B64[b0 >> 2]);
            sb.append(B64[((b0 & 3) << 4) | (b1 >> 4)]);
            sb.append(i + 1 < data.length ? B64[((b1 & 15) << 2) | (b2 >> 6)] : '=');
            sb.append(i + 2 < data.length ? B64[b2 & 63] : '=');
        }
        return sb.toString();
    }

    static byte[] b64Decode(String s) {
        if (s == null || s.length() % 4 != 0) {
            throw new IllegalArgumentException("bad base64 length");
        }
        int pad = 0;
        if (s.endsWith("==")) pad = 2;
        else if (s.endsWith("=")) pad = 1;
        byte[] out = new byte[s.length() / 4 * 3 - pad];
        int o = 0;
        for (int i = 0; i < s.length(); i += 4) {
            int[] v = new int[4];
            for (int j = 0; j < 4; j++) {
                char c = s.charAt(i + j);
                if (c == '=') {
                    if (i + j < s.length() - pad) {
                        throw new IllegalArgumentException("bad base64 padding");
                    }
                    v[j] = 0;
                } else {
                    v[j] = b64Value(c);
                }
            }
            int triple = (v[0] << 18) | (v[1] << 12) | (v[2] << 6) | v[3];
            if (o < out.length) out[o++] = (byte) (triple >> 16);
            if (o < out.length) out[o++] = (byte) (triple >> 8);
            if (o < out.length) out[o++] = (byte) triple;
        }
        return out;
    }

    private static int b64Value(char c) {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        throw new IllegalArgumentException("bad base64 character");
    }
}
