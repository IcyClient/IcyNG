package com.ali.icyng;

import java.util.Map;

/**
 * Encrypted-backup tests (synthetic payloads/passwords only): round-trip,
 * wrong password, tamper (ciphertext/header), expiry, downgrade/DoS
 * guards, size caps, PBKDF2 RFC vectors, Base64 codec.
 */
public class BackupTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }
    interface Throwing { void run() throws Exception; }
    static boolean throwsIae(Throwing t) {
        try { t.run(); return false; }
        catch (IllegalArgumentException e) { return true; }
        catch (Exception e) { return false; }
    }
    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }
    /** Flip one Base64 char inside a JSON string field's value. */
    static String tamperField(String envelope, String field) {
        Map<String, Object> m = MiniJson.parseObject(envelope);
        String v = (String) m.get(field);
        char c = v.charAt(4);
        char flipped = c == 'A' ? 'B' : 'A';
        m.put(field, v.substring(0, 4) + flipped + v.substring(5));
        return MiniJson.stringify(m);
    }
    static String withField(String envelope, String field, Object value) {
        Map<String, Object> m = MiniJson.parseObject(envelope);
        m.put(field, value);
        return MiniJson.stringify(m);
    }

    public static void main(String[] args) {
        String pw = "correct-horse-42";
        String payload = "{\"profiles\":[\"synthetic\"],\"note\":\"line1\\nline2\"}";

        // PBKDF2-HMAC-SHA256 known vectors (password/salt)
        check("pbkdf2 vector c=1", hex(Backup.deriveKey("password",
                "salt".getBytes(java.nio.charset.StandardCharsets.UTF_8), 1))
                .equals("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"));
        check("pbkdf2 vector c=4096", hex(Backup.deriveKey("password",
                "salt".getBytes(java.nio.charset.StandardCharsets.UTF_8), 4096))
                .equals("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"));

        // Base64 codec round-trip + strictness
        boolean b64ok = true;
        for (int len = 0; len <= 64; len++) {
            byte[] data = new byte[len];
            for (int i = 0; i < len; i++) data[i] = (byte) (i * 37 + len);
            if (!java.util.Arrays.equals(data, Backup.b64Decode(Backup.b64Encode(data)))) {
                b64ok = false;
            }
        }
        check("base64 round-trip 0..64", b64ok);
        check("base64 rejects bad char", throwsIae(() -> Backup.b64Decode("ab$=")));
        check("base64 rejects bad length", throwsIae(() -> Backup.b64Decode("abc")));
        check("base64 rejects inner padding", throwsIae(() -> Backup.b64Decode("a=bc")));

        // Round-trip + envelope shape
        long before = System.currentTimeMillis();
        String env = Backup.encrypt(pw, payload, 0);
        long after = System.currentTimeMillis();
        check("isBackup true", Backup.isBackup(env));
        check("round-trip", Backup.decrypt(pw, env, after).equals(payload));
        Map<String, Object> m = MiniJson.parseObject(env);
        check("envelope format", "icyng-backup".equals(m.get("format")));
        check("envelope version", Long.valueOf(1).equals(m.get("version")));
        check("envelope kdf", "PBKDF2-HMAC-SHA256".equals(m.get("kdf")));
        check("envelope iterations >=210k",
                ((Long) m.get("iterations")) >= 210_000);
        check("envelope field count", m.size() == 9);
        check("payload not in envelope", !env.contains("synthetic"));
        check("password not in envelope", !env.contains(pw));

        // Metadata without decrypt
        Backup.Metadata meta = Backup.metadata(env);
        check("metadata created in window",
                meta.createdAtMs >= before && meta.createdAtMs <= after);
        check("metadata no expiry", meta.expiresAtMs == 0 && !meta.hasExpiry()
                && !meta.isExpired(Long.MAX_VALUE - 1));
        check("metadata version/iterations",
                meta.version == 1 && meta.iterations == Backup.ITERATIONS);

        // Randomness: same input encrypts differently (salt+iv)
        String env2 = Backup.encrypt(pw, payload, 0);
        Map<String, Object> m2 = MiniJson.parseObject(env2);
        check("random salt/iv/ciphertext", !env.equals(env2)
                && !m.get("salt").equals(m2.get("salt"))
                && !m.get("iv").equals(m2.get("iv"))
                && !m.get("ciphertext").equals(m2.get("ciphertext")));

        // Unicode + empty payloads
        String uni = "سلام 🌍 ünïcodé \u0001 tail";
        check("unicode round-trip",
                Backup.decrypt(pw, Backup.encrypt(pw, uni), System.currentTimeMillis())
                        .equals(uni));
        check("empty payload round-trip",
                Backup.decrypt(pw, Backup.encrypt(pw, ""), System.currentTimeMillis())
                        .isEmpty());

        // Wrong password / tamper all rejected
        check("wrong password rejected",
                throwsIae(() -> Backup.decrypt("wrong-horse-42", env, after)));
        check("empty password rejected",
                throwsIae(() -> Backup.decrypt("", env, after)));
        check("null password rejected",
                throwsIae(() -> Backup.decrypt(null, env, after)));
        check("tampered ciphertext rejected", throwsIae(() ->
                Backup.decrypt(pw, tamperField(env, "ciphertext"), after)));
        check("tampered salt rejected", throwsIae(() ->
                Backup.decrypt(pw, tamperField(env, "salt"), after)));
        check("tampered iv rejected", throwsIae(() ->
                Backup.decrypt(pw, tamperField(env, "iv"), after)));
        check("tampered createdAt rejected (AAD)", throwsIae(() ->
                Backup.decrypt(pw, withField(env, "createdAt", before - 1000), after)));
        check("tampered expiresAt rejected (AAD)", throwsIae(() ->
                Backup.decrypt(pw, withField(env, "expiresAt", after + 999_999), after)));

        // Expiry: valid before, refused at/after expiresAt
        long expires = System.currentTimeMillis() + 60_000;
        String expEnv = Backup.encrypt(pw, payload, expires);
        check("metadata expiry", Backup.metadata(expEnv).expiresAtMs == expires
                && Backup.metadata(expEnv).hasExpiry()
                && Backup.metadata(expEnv).isExpired(expires)
                && !Backup.metadata(expEnv).isExpired(expires - 1));
        check("decrypt before expiry ok",
                Backup.decrypt(pw, expEnv, expires - 1).equals(payload));
        check("decrypt at expiry refused",
                throwsIae(() -> Backup.decrypt(pw, expEnv, expires)));
        check("decrypt after expiry refused",
                throwsIae(() -> Backup.decrypt(pw, expEnv, expires + 86_400_000L)));
        check("expired still isBackup", Backup.isBackup(expEnv));
        check("encrypt past expiry refused",
                throwsIae(() -> Backup.encrypt(pw, payload, 1000L)));
        check("encrypt negative expiry refused",
                throwsIae(() -> Backup.encrypt(pw, payload, -5L)));

        // Password policy + payload caps
        check("short password refused",
                throwsIae(() -> Backup.encrypt("short", payload, 0)));
        check("9-char password refused",
                throwsIae(() -> Backup.encrypt("123456789", payload, 0)));
        check("null password encrypt refused",
                throwsIae(() -> Backup.encrypt(null, payload, 0)));
        check("null payload refused", throwsIae(() -> Backup.encrypt(pw, null, 0)));
        StringBuilder big = new StringBuilder();
        for (int i = 0; i <= Backup.MAX_PAYLOAD_BYTES; i++) big.append('a');
        String bigPayload = big.toString();
        check("oversized payload refused",
                throwsIae(() -> Backup.encrypt(pw, bigPayload, 0)));

        // Bad format handling
        check("isBackup null/garbage/json", !Backup.isBackup(null)
                && !Backup.isBackup("") && !Backup.isBackup("hello")
                && !Backup.isBackup("{}") && !Backup.isBackup("[]")
                && !Backup.isBackup("{\"format\":\"other\"}"));
        check("metadata garbage throws", throwsIae(() -> Backup.metadata("hello")));
        check("decrypt garbage throws", throwsIae(() -> Backup.decrypt(pw, "hello", after)));
        check("wrong format refused", throwsIae(() ->
                Backup.decrypt(pw, withField(env, "format", "other"), after)));
        check("wrong version refused", throwsIae(() ->
                Backup.decrypt(pw, withField(env, "version", 2L), after)));
        check("wrong kdf refused", throwsIae(() ->
                Backup.decrypt(pw, withField(env, "kdf", "scrypt"), after)));
        check("downgraded iterations refused", throwsIae(() ->
                Backup.decrypt(pw, withField(env, "iterations", 1000L), after)));
        check("inflated iterations refused (DoS)", throwsIae(() ->
                Backup.decrypt(pw, withField(env, "iterations", 999_999_999L), after)));
        check("fractional iterations refused", throwsIae(() ->
                Backup.decrypt(pw, withField(env, "iterations", 600000.0), after)));
        check("string iterations refused", throwsIae(() ->
                Backup.decrypt(pw, withField(env, "iterations", "600000"), after)));
        Map<String, Object> extra = MiniJson.parseObject(env);
        extra.put("smuggled", "x");
        check("extra field refused", !Backup.isBackup(MiniJson.stringify(extra)));
        Map<String, Object> missing = MiniJson.parseObject(env);
        missing.remove("iv");
        check("missing field refused", !Backup.isBackup(MiniJson.stringify(missing)));
        check("truncated envelope refused",
                !Backup.isBackup(env.substring(0, env.length() / 2)));
        StringBuilder huge = new StringBuilder();
        for (int i = 0; i <= Backup.MAX_ENVELOPE_CHARS; i++) huge.append('a');
        check("oversized envelope refused", !Backup.isBackup(huge.toString())
                && throwsIae(() -> Backup.decrypt(pw, huge.toString(), after)));

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        System.out.println("BackupTest " + passed + "/" + (passed + failed)
                + (failed == 0 ? " PASS" : " FAIL"));
        if (failed > 0) System.exit(1);
    }
}
