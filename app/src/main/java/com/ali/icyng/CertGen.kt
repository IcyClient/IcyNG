package com.ali.icyng

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.util.Calendar
import java.util.Date
import java.util.TimeZone

/**
 * Personal CA certificate generation for MITM-DomainFronting,
 * fully on-device (pure Java DER encoding, no library, no network).
 *
 * The user generates their OWN pair inside the app, only from an
 * explicit user action. generate() returns the private-key PEM in
 * memory only; the caller must persist it through
 * MitmCertStore.saveGeneratedPair (Android-KeyStore-wrapped
 * mycert.key.enc at rest), never by writing mycert.key plaintext.
 * The private key is never shared, exported or uploaded by the app.
 * Only the .crt is meant to be installed as a user CA in Android.
 * Never use someone else's certificate: whoever holds the matching
 * private key could impersonate any site to you.
 */
class CertGen {
    private constructor() {
    }
    class Generated {
        @JvmField var certPem: String? = null
        @JvmField var keyPem: String? = null
    }
    /** Public certificate facts for display: SHA-256 fingerprint
         *  (colon hex), validity window, DER bytes for the Android
         *  install intent. Never touches the private key. */
    class Info {
        @JvmField var fingerprint: String? = ""
        @JvmField var notBeforeMs: Long = (0).toLong()
        @JvmField var notAfterMs: Long = (0).toLong()
        @JvmField var der: ByteArray? = ByteArray(0)
        @JvmField var validNow: Boolean = false
    }
    companion object {
        @JvmStatic fun info(certPem: String?): CertGen.Info? {
            var `out`: CertGen.Info? = CertGen.Info()
            try {
                // v2.92 audit: exactly one PEM block; appended certs
                // changed fingerprint/der instead of being rejected.
                var pem: String = (certPem)!!.trim { it <= ' ' }
                var begin: String? = "-----BEGIN CERTIFICATE-----"
                var end: String? = "-----END CERTIFICATE-----"
                if (!((pem)!!.startsWith((begin)!!)) || !((pem)!!.endsWith((end)!!)) || ((pem)!!.indexOf((begin)!!, (begin)!!.length) >= 0)) {
                    throw IllegalArgumentException("cert pem")
                }
                // Extra non-base64 data inside the PEM block
                // invalidates it (batch11-13) instead of
                // silently changing fingerprint/DER.
                var b64: String? = ((pem)!!.substring((begin)!!.length, ((pem)!!.length - (end)!!.length)))!!.replace(Regex("\\s"), "")
                if (!((b64)!!.matches(Regex("[A-Za-z0-9+/]+={0,2}")))) {
                    throw IllegalArgumentException("pem-b64")
                }
                // Extra non-base64 data inside the PEM block
                // invalidates it (batch11-13) instead of
                // silently changing fingerprint/DER.
                if (!((b64)!!.matches(Regex("[A-Za-z0-9+/]+={0,2}")))) {
                    throw IllegalArgumentException("pem-b64")
                }
                (`out`)!!.der = B64.decode(b64)
                var cert: java.security.cert.X509Certificate? = (((java.security.cert.CertificateFactory.getInstance("X.509"))!!.generateCertificate(java.io.ByteArrayInputStream((`out`)!!.der))) as java.security.cert.X509Certificate?)
                (`out`)!!.der = (cert)!!.getEncoded()
                var digest: ByteArray? = (java.security.MessageDigest.getInstance("SHA-256"))!!.digest((`out`)!!.der)
                var sb: StringBuilder? = StringBuilder()
                var i____loop1: Int = 0
                __loop1@ while ((i____loop1 < (digest)!!.size)) {
                    if ((i____loop1 > 0)) {
                        (sb)!!.append(':')
                    }
                    (sb)!!.append(java.lang.String.format(java.util.Locale.ROOT, "%02X", (digest)!![i____loop1]))
                    i____loop1++
                }
                (`out`)!!.fingerprint = (sb)!!.toString()
                (`out`)!!.notBeforeMs = ((cert)!!.getNotBefore())!!.getTime()
                (`out`)!!.notAfterMs = ((cert)!!.getNotAfter())!!.getTime()
                var now: Long = System.currentTimeMillis()
                (`out`)!!.validNow = ((now >= (`out`)!!.notBeforeMs) && (now <= (`out`)!!.notAfterMs))
            } catch (ignored: Exception) {
                (`out`)!!.fingerprint = ""
                (`out`)!!.der = ByteArray(0)
            }
            return `out`
        }
        /** RSA-2048 self-signed CA (basicConstraints CA:TRUE, keyCertSign). */
        @JvmStatic fun generate(commonName: String?): CertGen.Generated? {
            var kpg: KeyPairGenerator? = KeyPairGenerator.getInstance("RSA")
            (kpg)!!.initialize(2048, SecureRandom())
            var kp: KeyPair? = (kpg)!!.generateKeyPair()
            var tbs: ByteArray? = tbsCertificate(commonName, kp)
            var sig: Signature? = Signature.getInstance("SHA256withRSA")
            (sig)!!.initSign((kp)!!.getPrivate())
            (sig)!!.update(tbs)
            var signature: ByteArray? = (sig)!!.sign()
            var cert: ByteArray? = seq(concat(tbs, sha256RsaAlgId(), bitString(signature)))
            // Re-read and verify our own certificate before handing it out:
            // parse, self-signature, CA basic constraints, validity window.
            var cf: java.security.cert.CertificateFactory? = java.security.cert.CertificateFactory.getInstance("X.509")
            var parsed: java.security.cert.X509Certificate? = (((cf)!!.generateCertificate(java.io.ByteArrayInputStream(cert))) as java.security.cert.X509Certificate?)
            (parsed)!!.verify((kp)!!.getPublic())
            (parsed)!!.checkValidity()
            if (((parsed)!!.getBasicConstraints() != 0)) {
                throw IllegalStateException("CA pathLen constraint missing")
            }
            if (((parsed)!!.getExtensionValue("2.5.29.30") == null)) {
                throw IllegalStateException("NameConstraints missing")
            }
            var g: CertGen.Generated? = CertGen.Generated()
            (g)!!.certPem = pem("CERTIFICATE", cert)
            // PKCS#8 private key, exactly what Xray's keyFile expects.
            (g)!!.keyPem = pem("PRIVATE KEY", ((kp)!!.getPrivate())!!.getEncoded())
            return g
        }
        private @JvmStatic fun tbsCertificate(cn: String?, kp: KeyPair?): ByteArray? {
            var cal: Calendar? = Calendar.getInstance(TimeZone.getTimeZone("UTC"))
            (cal)!!.add(Calendar.DAY_OF_YEAR, -(1))
            var notBefore: Date? = (cal)!!.getTime()
            (cal)!!.add(Calendar.YEAR, 2)
            // shorter-lived personal CA
            var notAfter: Date? = (cal)!!.getTime()
            var serial: ByteArray? = ByteArray(16)
            SecureRandom().nextBytes(serial)
            (serial)!![0] = ((((serial)!![0]).toInt() and 0x7f)).toByte()
            // positive
            if ((((serial)!![0]).toInt() == 0)) {
                (serial)!![0] = (1).toByte()
            }
            var name: ByteArray? = distinguishedName(cn)
            // Extensions: basicConstraints CA:TRUE (critical),
            // keyUsage keyCertSign + cRLSign (critical).
            var bc: ByteArray? = seq(concat(oid(2, 5, 29, 19), boolTrue(), octetString(seq(concat(boolTrue(), integer(BigInteger.ZERO))))))
            // CA:TRUE, pathLen 0
            var ku: ByteArray? = seq(concat(oid(2, 5, 29, 15), boolTrue(), octetString(bitString(byteArrayOf((0x06).toByte()), 1))))
            // NameConstraints (critical): permitted subtree is DNS
            // names only, so this personal CA cannot certify IP, email,
            // URI or directory names. Empty dNSName = all DNS names
            // (MITM fronting needs arbitrary site names).
            var nc: ByteArray? = seq(concat(oid(2, 5, 29, 30), boolTrue(), octetString(seq(tlv(0xa0, seq(tlv(0x82, ByteArray(0))))))))
            var extensions: ByteArray? = explicit(3, seq(concat(bc, ku, nc)))
            return seq(concat(explicit(0, integer(java.math.BigInteger.valueOf((2).toLong()))), integer(BigInteger(1, serial)), sha256RsaAlgId(), name, seq(concat(validityTime(notBefore), validityTime(notAfter))), name, ((kp)!!.getPublic())!!.getEncoded(), extensions))
        }
        // v3
        // issuer = subject (self-signed)
        // SubjectPublicKeyInfo, already DER
        /** CN for the subject/issuer: X.520 ub-common-name is 64
             *  characters; control/bidi/format characters are
             *  stripped so a crafted name cannot spoof the CA
             *  identity shown by Android (audit v3.02). */
        internal @JvmStatic fun sanitizeCn(cn: String?): String? {
            var raw: String? = if (cn == null) "" else cn
            var sb: StringBuilder? = StringBuilder()
            var count: Int = 0
            var i: Int = 0
            while (i < (raw)!!.length && count < 64) {
                var cp: Int = (raw)!!.codePointAt(i)
                i += Character.charCount(cp)
                var type: Int = Character.getType(cp)
                if (cp < 0x20 || cp == 0x7f ||
                    type == Character.CONTROL.toInt() ||
                    type == Character.FORMAT.toInt() ||
                    cp == 0x202a || cp == 0x202b || cp == 0x202c ||
                    cp == 0x202d || cp == 0x202e || cp == 0x2066 ||
                    cp == 0x2067 || cp == 0x2068 || cp == 0x2069) {
                    continue
                }
                (sb)!!.appendCodePoint(cp)
                count++
            }
            var safe: String = ((sb)!!.toString()).trim { it <= ' ' }
            return if ((safe)!!.isEmpty()) "IcyNG Personal CA" else safe
        }
        private @JvmStatic fun distinguishedName(cn: String?): ByteArray? {
            // RDNSequence with a single CN (UTF8String).
            return seq(`set`(seq(concat(oid(2, 5, 4, 3), utf8(sanitizeCn(cn))))))
        }
        private @JvmStatic fun sha256RsaAlgId(): ByteArray? {
            // 1.2.840.113549.1.1.11 sha256WithRSAEncryption + NULL params
            return seq(concat(oid(1, 2, 840, 113549, 1, 1, 11), byteArrayOf((0x05).toByte(), (0x00).toByte())))
        }
        internal @JvmStatic fun pem(label: String?, der: ByteArray?): String? {
            var b64: String? = B64.encode(der)
            var sb: StringBuilder? = StringBuilder()
            (((sb)!!.append("-----BEGIN "))!!.append(label))!!.append("-----\n")
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < (b64)!!.length)) {
                ((sb)!!.append(b64, i____loop2, Math.min((b64)!!.length, (i____loop2 + 64))))!!.append('\n')
                i____loop2 = (i____loop2 + 64)
            }
            (((sb)!!.append("-----END "))!!.append(label))!!.append("-----\n")
            return (sb)!!.toString()
        }
        // ------------------------------------------------------------ DER
        private @JvmStatic fun tlv(tag: Int, content: ByteArray?): ByteArray? {
            var `out`: ByteArrayOutputStream? = ByteArrayOutputStream()
            (`out`)!!.write(tag)
            var len: Int = (content)!!.size
            if ((len < 128)) {
                (`out`)!!.write(len)
            } else {
                var bytes: Int = 0
                var v____loop3: Int = len
                __loop3@ while ((v____loop3 > 0)) {
                    bytes++
                    v____loop3 = (v____loop3 shr 8)
                }
                (`out`)!!.write((0x80 or bytes))
                var i____loop4: Int = (bytes - 1)
                __loop4@ while ((i____loop4 >= 0)) {
                    (`out`)!!.write(((len shr (8 * i____loop4)) and 0xff))
                    i____loop4--
                }
            }
            (`out`)!!.write((content)!!, 0, (content)!!.size)
            return (`out`)!!.toByteArray()
        }
        private @JvmStatic fun concat(vararg parts: ByteArray?): ByteArray? {
            var `out`: ByteArrayOutputStream? = ByteArrayOutputStream()
            __loop5@ for (p in (parts)!!) {
                (`out`)!!.write((p)!!, 0, (p)!!.size)
            }
            return (`out`)!!.toByteArray()
        }
        private @JvmStatic fun seq(content: ByteArray?): ByteArray? {
            return tlv(0x30, content)
        }
        private @JvmStatic fun `set`(content: ByteArray?): ByteArray? {
            return tlv(0x31, content)
        }
        private @JvmStatic fun explicit(n: Int, content: ByteArray?): ByteArray? {
            return tlv((0xa0 + n), content)
        }
        private @JvmStatic fun integer(v: BigInteger?): ByteArray? {
            return tlv(0x02, (v)!!.toByteArray())
        }
        private @JvmStatic fun boolTrue(): ByteArray? {
            return byteArrayOf((0x01).toByte(), (0x01).toByte(), (0xff).toByte())
        }
        private @JvmStatic fun octetString(content: ByteArray?): ByteArray? {
            return tlv(0x04, content)
        }
        private @JvmStatic fun utf8(s: String?): ByteArray? {
            return tlv(0x0c, (s)!!.toByteArray(StandardCharsets.UTF_8))
        }
        private @JvmStatic fun bitString(`data`: ByteArray?): ByteArray? {
            return bitString(`data`, 0)
        }
        private @JvmStatic fun bitString(`data`: ByteArray?, unusedBits: Int): ByteArray? {
            var content: ByteArray? = ByteArray(((data)!!.size + 1))
            (content)!![0] = (unusedBits).toByte()
            System.arraycopy(`data`, 0, content, 1, (data)!!.size)
            return tlv(0x03, content)
        }
        private @JvmStatic fun oid(vararg arcs: Int): ByteArray? {
            var body: ByteArrayOutputStream? = ByteArrayOutputStream()
            (body)!!.write(((((arcs)!![0] * 40) + (arcs)!![1]))!!)
            var i____loop6: Int = 2
            __loop6@ while ((i____loop6 < (arcs)!!.size)) {
                var v: Int = (arcs)!![i____loop6]
                var stack: IntArray? = IntArray(5)
                var n: Int = 0
                (stack)!![n++] = (v and 0x7f)
                v = (v shr 7)
                __loop7@ while ((v > 0)) {
                    (stack)!![n++] = (0x80 or (v and 0x7f))
                    v = (v shr 7)
                }
                var j____loop8: Int = (n - 1)
                __loop8@ while ((j____loop8 >= 0)) {
                    (body)!!.write(((stack)!![j____loop8])!!)
                    j____loop8--
                }
                i____loop6++
            }
            return tlv(0x06, (body)!!.toByteArray())
        }
        /** RFC 5280 validity encoding (audit v3.02): UTCTime
             *  only for 1950..2049; outside that window (a device
             *  clock near/after 2048 makes notAfter >= 2050, which
             *  UTCTime would silently wrap to 19xx) use
             *  GeneralizedTime with a 4-digit year. */
        /** QA-line name for validityTime (same RFC 5280 rule). */
        internal @JvmStatic fun utcTime(d: Date?): ByteArray? =
            validityTime(d)
        internal @JvmStatic fun validityTime(d: Date?): ByteArray? {
            var c: Calendar? = Calendar.getInstance(TimeZone.getTimeZone("UTC"))
            (c)!!.setTime(d)
            var year: Int = (c)!!.`get`(Calendar.YEAR)
            return if (year in 1950..2049) {
                var s: String? = java.lang.String.format(java.util.Locale.ROOT, "%02d%02d%02d%02d%02d%02dZ", (year % 100), ((c)!!.`get`(Calendar.MONTH) + 1), (c)!!.`get`(Calendar.DAY_OF_MONTH), (c)!!.`get`(Calendar.HOUR_OF_DAY), (c)!!.`get`(Calendar.MINUTE), (c)!!.`get`(Calendar.SECOND))
                tlv(0x17, (s)!!.toByteArray(StandardCharsets.US_ASCII))
            } else {
                var s: String? = java.lang.String.format(java.util.Locale.ROOT, "%04d%02d%02d%02d%02d%02dZ", year, ((c)!!.`get`(Calendar.MONTH) + 1), (c)!!.`get`(Calendar.DAY_OF_MONTH), (c)!!.`get`(Calendar.HOUR_OF_DAY), (c)!!.`get`(Calendar.MINUTE), (c)!!.`get`(Calendar.SECOND))
                tlv(0x18, (s)!!.toByteArray(StandardCharsets.US_ASCII))
            }
        }
    }
}
