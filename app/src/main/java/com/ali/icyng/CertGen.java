package com.ali.icyng;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Calendar;
import java.util.Date;
import java.util.TimeZone;

/**
 * Personal CA certificate generation for MITM-DomainFronting,
 * fully on-device (pure Java DER encoding, no library, no network).
 *
 * The user generates their OWN mycert.crt / mycert.key pair inside
 * the app: the private key is written only to the app-private asset
 * folder and is never shared, exported or uploaded by the app.
 * Only the .crt is meant to be installed as a user CA in Android.
 * Never use someone else's certificate: whoever holds the matching
 * private key could impersonate any site to you.
 */
public final class CertGen {
    private CertGen() {}

    public static final class Generated {
        public String certPem;
        public String keyPem;
    }

    /** Public certificate facts for display: SHA-256 fingerprint
     *  (colon hex), validity window, DER bytes for the Android
     *  install intent. Never touches the private key. */
    public static final class Info {
        public String fingerprint = "";
        public long notBeforeMs = 0;
        public long notAfterMs = 0;
        public byte[] der = new byte[0];
        public boolean validNow = false;
    }

    public static Info info(String certPem) {
        Info out = new Info();
        try {
            String b64 = certPem.replace("-----BEGIN CERTIFICATE-----", "")
                    .replace("-----END CERTIFICATE-----", "")
                    .replaceAll("\\s", "");
            out.der = B64.decode(b64);
            java.security.cert.X509Certificate cert =
                    (java.security.cert.X509Certificate)
                    java.security.cert.CertificateFactory
                            .getInstance("X.509").generateCertificate(
                                    new java.io.ByteArrayInputStream(
                                            out.der));
            byte[] digest = java.security.MessageDigest
                    .getInstance("SHA-256").digest(out.der);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < digest.length; i++) {
                if (i > 0) sb.append(':');
                sb.append(String.format("%02X", digest[i]));
            }
            out.fingerprint = sb.toString();
            out.notBeforeMs = cert.getNotBefore().getTime();
            out.notAfterMs = cert.getNotAfter().getTime();
            long now = System.currentTimeMillis();
            out.validNow = now >= out.notBeforeMs && now <= out.notAfterMs;
        } catch (Exception ignored) {
            out.fingerprint = "";
            out.der = new byte[0];
        }
        return out;
    }

    /** RSA-2048 self-signed CA (basicConstraints CA:TRUE, keyCertSign). */
    public static Generated generate(String commonName) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();
        byte[] tbs = tbsCertificate(commonName, kp);
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(tbs);
        byte[] signature = sig.sign();
        byte[] cert = seq(concat(tbs, sha256RsaAlgId(),
                bitString(signature)));
        // Re-read and verify our own certificate before handing it out:
        // parse, self-signature, CA basic constraints, validity window.
        java.security.cert.CertificateFactory cf =
                java.security.cert.CertificateFactory.getInstance("X.509");
        java.security.cert.X509Certificate parsed =
                (java.security.cert.X509Certificate) cf.generateCertificate(
                        new java.io.ByteArrayInputStream(cert));
        parsed.verify(kp.getPublic());
        parsed.checkValidity();
        if (parsed.getBasicConstraints() != 0)
            throw new IllegalStateException("CA pathLen constraint missing");
        if (parsed.getExtensionValue("2.5.29.30") == null)
            throw new IllegalStateException("NameConstraints missing");
        Generated g = new Generated();
        g.certPem = pem("CERTIFICATE", cert);
        // PKCS#8 private key, exactly what Xray's keyFile expects.
        g.keyPem = pem("PRIVATE KEY", kp.getPrivate().getEncoded());
        return g;
    }

    private static byte[] tbsCertificate(String cn, KeyPair kp)
            throws Exception {
        Calendar cal = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        cal.add(Calendar.DAY_OF_YEAR, -1);
        Date notBefore = cal.getTime();
        cal.add(Calendar.YEAR, 2); // shorter-lived personal CA
        Date notAfter = cal.getTime();
        byte[] serial = new byte[16];
        new SecureRandom().nextBytes(serial);
        serial[0] &= 0x7f; // positive
        if (serial[0] == 0) serial[0] = 1;
        byte[] name = distinguishedName(cn);
        // Extensions: basicConstraints CA:TRUE (critical),
        // keyUsage keyCertSign + cRLSign (critical).
        byte[] bc = seq(concat(oid(2, 5, 29, 19), boolTrue(),
                octetString(seq(concat(boolTrue(),
                        integer(BigInteger.ZERO)))))); // CA:TRUE, pathLen 0
        byte[] ku = seq(concat(oid(2, 5, 29, 15), boolTrue(),
                octetString(bitString(new byte[]{0x06}, 1))));
        // NameConstraints (critical): permitted subtree is DNS
        // names only, so this personal CA cannot certify IP, email,
        // URI or directory names. Empty dNSName = all DNS names
        // (MITM fronting needs arbitrary site names).
        byte[] nc = seq(concat(oid(2, 5, 29, 30), boolTrue(),
                octetString(seq(tlv(0xa0, seq(
                        tlv(0x82, new byte[0])))))));
        byte[] extensions = explicit(3, seq(concat(bc, ku, nc)));
        return seq(concat(
                explicit(0, integer(BigInteger.valueOf(2))), // v3
                integer(new BigInteger(1, serial)),
                sha256RsaAlgId(),
                name,                       // issuer = subject (self-signed)
                seq(concat(utcTime(notBefore), utcTime(notAfter))),
                name,
                kp.getPublic().getEncoded(), // SubjectPublicKeyInfo, already DER
                extensions));
    }

    private static byte[] distinguishedName(String cn) {
        String safe = (cn == null || cn.trim().isEmpty())
                ? "IcyNG Personal CA" : cn.trim();
        // RDNSequence with a single CN (UTF8String).
        return seq(set(seq(concat(oid(2, 5, 4, 3), utf8(safe)))));
    }

    private static byte[] sha256RsaAlgId() {
        // 1.2.840.113549.1.1.11 sha256WithRSAEncryption + NULL params
        return seq(concat(oid(1, 2, 840, 113549, 1, 1, 11),
                new byte[]{0x05, 0x00}));
    }

    static String pem(String label, byte[] der) {
        String b64 = B64.encode(der);
        StringBuilder sb = new StringBuilder();
        sb.append("-----BEGIN ").append(label).append("-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(b64.length(), i + 64)).append('\n');
        }
        sb.append("-----END ").append(label).append("-----\n");
        return sb.toString();
    }

    // ------------------------------------------------------------ DER

    private static byte[] tlv(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int len = content.length;
        if (len < 128) {
            out.write(len);
        } else {
            int bytes = 0;
            for (int v = len; v > 0; v >>= 8) bytes++;
            out.write(0x80 | bytes);
            for (int i = bytes - 1; i >= 0; i--) out.write((len >> (8 * i)) & 0xff);
        }
        out.write(content, 0, content.length);
        return out.toByteArray();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) out.write(p, 0, p.length);
        return out.toByteArray();
    }

    private static byte[] seq(byte[] content) { return tlv(0x30, content); }
    private static byte[] set(byte[] content) { return tlv(0x31, content); }
    private static byte[] explicit(int n, byte[] content) {
        return tlv(0xa0 + n, content);
    }
    private static byte[] integer(BigInteger v) {
        return tlv(0x02, v.toByteArray());
    }
    private static byte[] boolTrue() { return new byte[]{0x01, 0x01, (byte) 0xff}; }
    private static byte[] octetString(byte[] content) { return tlv(0x04, content); }
    private static byte[] utf8(String s) {
        return tlv(0x0c, s.getBytes(StandardCharsets.UTF_8));
    }
    private static byte[] bitString(byte[] data) { return bitString(data, 0); }
    private static byte[] bitString(byte[] data, int unusedBits) {
        byte[] content = new byte[data.length + 1];
        content[0] = (byte) unusedBits;
        System.arraycopy(data, 0, content, 1, data.length);
        return tlv(0x03, content);
    }

    private static byte[] oid(int... arcs) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(arcs[0] * 40 + arcs[1]);
        for (int i = 2; i < arcs.length; i++) {
            int v = arcs[i];
            int[] stack = new int[5];
            int n = 0;
            stack[n++] = v & 0x7f;
            v >>= 7;
            while (v > 0) { stack[n++] = 0x80 | (v & 0x7f); v >>= 7; }
            for (int j = n - 1; j >= 0; j--) body.write(stack[j]);
        }
        return tlv(0x06, body.toByteArray());
    }

    private static byte[] utcTime(Date d) {
        Calendar c = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        c.setTime(d);
        String s = String.format(java.util.Locale.ROOT,
                "%02d%02d%02d%02d%02d%02dZ",
                c.get(Calendar.YEAR) % 100, c.get(Calendar.MONTH) + 1,
                c.get(Calendar.DAY_OF_MONTH), c.get(Calendar.HOUR_OF_DAY),
                c.get(Calendar.MINUTE), c.get(Calendar.SECOND));
        return tlv(0x17, s.getBytes(StandardCharsets.US_ASCII));
    }
}
