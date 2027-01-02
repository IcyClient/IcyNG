package com.ali.icyng

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * At-rest storage for the personal MITM CA pair (post-final item 25).
 *
 * Resting state is mycert.crt (public) plus mycert.key.enc. The
 * private-key PEM is AES-256-GCM encrypted under a non-exportable
 * Android KeyStore key and bound to the certificate fingerprint as
 * AAD. Xray still requires a mycert.key file while the core runs, so
 * the service materializes that file owner-only immediately before
 * startLoop and secure-deletes it after stopLoop. The private key is
 * never exported, shared or logged. KeyStore failure is explicit:
 * there is no plaintext fallback.
 */
object MitmCertStore {
    const val CERT_FILE: String = "mycert.crt"
    const val KEY_FILE: String = "mycert.key"
    const val ENC_FILE: String = "mycert.key.enc"
    const val CERT_BAK_FILE: String = "mycert.crt.bak"
    const val KEY_BAK_FILE: String = "mycert.key.bak"
    const val ENC_BAK_FILE: String = "mycert.key.enc.bak"

    private const val ALIAS: String = "icyng-mitm-wrap-v1"
    private const val MAX_FILE_BYTES: Int = 65536
    private val MAGIC: ByteArray =
        "ICYNG-MITM-KEY-ENC-v1\n".toByteArray(StandardCharsets.UTF_8)
    private val LOCK: Any = Any()
    private val PROTECTED_NAMES: Set<String> = run {
        val out = LinkedHashSet<String>()
        for (name in listOf(
            CERT_FILE, KEY_FILE, ENC_FILE,
            CERT_BAK_FILE, KEY_BAK_FILE, ENC_BAK_FILE)) {
            out.add(name)
            out.add(name + ".tmp")
            out.add(name + ".import-tmp")
        }
        out
    }

    @JvmStatic fun certFile(dir: File): File = File(dir, CERT_FILE)
    @JvmStatic fun keyFile(dir: File): File = File(dir, KEY_FILE)
    @JvmStatic fun encFile(dir: File): File = File(dir, ENC_FILE)

    @JvmStatic fun isProtectedAssetName(name: String?): Boolean {
        val base = (name ?: "").trim { it <= ' ' }
            .substringAfterLast('/')
            .substringAfterLast('\\')
            .lowercase(java.util.Locale.ROOT)
        return PROTECTED_NAMES.contains(base)
    }

    @JvmStatic fun hasEncryptedPairShape(dir: File): Boolean {
        return certFile(dir).isFile && encFile(dir).isFile
    }

    @JvmStatic fun hasLegacyPairShape(dir: File): Boolean {
        return certFile(dir).isFile && keyFile(dir).isFile &&
            !encFile(dir).isFile
    }

    @JvmStatic fun hasAnyPairShape(dir: File): Boolean {
        return certFile(dir).isFile &&
            (encFile(dir).isFile || keyFile(dir).isFile)
    }

    @JvmStatic fun configNeedsMaterializedKey(config: String?): Boolean {
        if (config.isNullOrEmpty()) return false
        return Regex("(?i)\"keyFile\"\\s*:\\s*\"mycert\\.key\"")
            .containsMatchIn(config)
    }

    /** Full pair status. Legacy plaintext is reported, never used. */
    @JvmStatic fun status(dir: File, nowMs: Long): String {
        synchronized(LOCK) {
            return statusForFiles(
                certFile(dir), encFile(dir), keyFile(dir), nowMs)
        }
    }

    private fun statusForFiles(
        cert: File, enc: File, legacyKey: File, nowMs: Long
    ): String {
        if (!cert.isFile) return "missing"
        val certPem = try {
            readBoundedText(cert)
        } catch (e: Exception) {
            return "cert-parse"
        }
        if (certPem.isBlank()) return "missing"
        if (!enc.isFile) {
            return if (legacyKey.isFile) {
                "legacy-key-migration-required"
            } else {
                "missing"
            }
        }
        val keyPem = try {
            readKeyPemFromFiles(cert, enc)
        } catch (e: IllegalStateException) {
            return e.message ?: "key-decrypt-failed"
        } catch (e: Exception) {
            return "key-decrypt-failed"
        }
        return Profile.mitmCertStatus(certPem, keyPem, nowMs)
            ?: "key-parse"
    }

    /** Decrypts the private-key PEM in memory only. */
    @JvmStatic fun readKeyPem(dir: File): String {
        synchronized(LOCK) {
            if (!encFile(dir).isFile) {
                throw IllegalStateException(
                    if (keyFile(dir).isFile) {
                        "legacy-key-migration-required"
                    } else {
                        "missing"
                    })
            }
            return readKeyPemFromFiles(certFile(dir), encFile(dir))
        }
    }

    private fun readKeyPemFromFiles(cert: File, enc: File): String {
        val certPem = readBoundedText(cert)
        if (certPem.isBlank()) {
            throw IllegalStateException("missing")
        }
        val blob = readBoundedBytes(enc)
        var plain: ByteArray? = null
        try {
            plain = unwrap(blob, certPem)
            return String(plain, StandardCharsets.UTF_8)
        } finally {
            if (plain != null) Arrays.fill(plain, 0)
            Arrays.fill(blob, 0)
        }
    }

    /**
     * Writes the owner-only mycert.key file Xray requires. Call only
     * immediately before CoreController.startLoop for a config that
     * references mycert.key, and pair it with deleteMaterializedKey
     * after stopLoop on every exit path.
     */
    @JvmStatic fun materializeKeyForCore(dir: File) {
        synchronized(LOCK) {
            val current = status(dir, System.currentTimeMillis())
            if (!"ok".equals(current)) {
                throw IllegalStateException(current)
            }
            val keyPem = readKeyPem(dir)
            val bytes = keyPem.toByteArray(StandardCharsets.UTF_8)
            try {
                writeBytesAtomicOwnerOnly(keyFile(dir), bytes)
            } finally {
                Arrays.fill(bytes, 0)
            }
        }
    }

    /** Overwrites and deletes the materialized plaintext key. */
    @JvmStatic fun deleteMaterializedKey(dir: File): Boolean {
        synchronized(LOCK) {
            val a = secureDelete(keyFile(dir))
            val b = secureDelete(File(dir, KEY_FILE + ".tmp"))
            return a && b && !keyFile(dir).exists()
        }
    }

    /** Plaintext-key-bearing file names (fix7 M-a): the
     *  materialized key, its backup and every tmp form a
     *  crash can leave behind. The cert card checks these
     *  too, so it never shows healthy while a plaintext
     *  backup remains beside the encrypted pair. */
    @JvmStatic fun plaintextLeftoverNames(): Array<String> {
        return arrayOf(
            KEY_FILE, KEY_BAK_FILE,
            KEY_FILE + ".tmp", KEY_BAK_FILE + ".tmp",
            KEY_FILE + ".import-tmp",
            KEY_BAK_FILE + ".import-tmp")
    }

    @JvmStatic fun hasPlaintextLeftover(dir: File): Boolean {
        return plaintextLeftoverNames().any {
            File(dir, it).exists()
        }
    }

    /** fix7 M-a: checked delete for recovery cleanup;
     *  any undeleted backup/tmp/materialized key is the
     *  named failure, never a silent healthy claim. */
    private fun checkedDelete(file: File) {
        if (!secureDelete(file) || file.exists()) {
            throw IllegalStateException(
                "mitm-plaintext-delete-failed")
        }
    }

    /**
     * Saves a newly generated pair. The new key is wrapped before any
     * live file is touched. Existing cert/encrypted/legacy files are
     * backed up first and restored on failure; backups and any legacy
     * plaintext are secure-deleted only after the new pair verifies.
     */
    @JvmStatic fun saveGeneratedPair(
        dir: File, certPem: String?, keyPem: String?
    ) {
        synchronized(LOCK) {
            if (certPem.isNullOrBlank() || keyPem.isNullOrBlank()) {
                throw IllegalStateException("missing")
            }
            val generatedStatus = Profile.mitmCertStatus(
                certPem, keyPem, System.currentTimeMillis())
            if (!"ok".equals(generatedStatus)) {
                throw IllegalStateException(
                    generatedStatus ?: "key-parse")
            }
            val plain = keyPem.toByteArray(StandardCharsets.UTF_8)
            val blob = try {
                wrap(plain, certPem, encFile(dir).isFile)
            } finally {
                Arrays.fill(plain, 0)
            }

            val crt = certFile(dir)
            val enc = encFile(dir)
            val legacy = keyFile(dir)
            val crtBak = File(dir, CERT_BAK_FILE)
            val encBak = File(dir, ENC_BAK_FILE)
            val keyBak = File(dir, KEY_BAK_FILE)
            var backedCert = false
            var backedEnc = false
            var backedLegacy = false
            var committed = false
            try {
                if (crt.isFile) {
                    writeBytesAtomicOwnerOnly(
                        crtBak, readBoundedBytes(crt))
                    backedCert = true
                }
                if (enc.isFile) {
                    writeBytesAtomicOwnerOnly(
                        encBak, readBoundedBytes(enc))
                    backedEnc = true
                }
                if (legacy.isFile) {
                    writeBytesAtomicOwnerOnly(
                        keyBak, readBoundedBytes(legacy))
                    backedLegacy = true
                }
                writeBytesAtomicOwnerOnly(
                    crt, certPem.toByteArray(StandardCharsets.UTF_8))
                writeBytesAtomicOwnerOnly(enc, blob)
                val savedStatus = statusForFiles(
                    crt, enc, legacy, System.currentTimeMillis())
                if (!"ok".equals(savedStatus)) {
                    throw IllegalStateException(
                        savedStatus ?: "key-parse")
                }
                committed = true
                // The encrypted pair is live and verified.
                // Cleanup is checked: a surviving legacy/
                // backup/materialized plaintext key is a
                // named failure, never a clean success, and
                // it must not roll the verified pair back.
                checkedDelete(legacy)
                checkedDelete(crtBak)
                checkedDelete(encBak)
                checkedDelete(keyBak)
                checkedDelete(File(dir, KEY_FILE + ".import-tmp"))
                checkedDelete(
                    File(dir, KEY_BAK_FILE + ".import-tmp"))
                if (!deleteMaterializedKey(dir)) {
                    throw IllegalStateException(
                        "mitm-plaintext-delete-failed")
                }
            } catch (e: Throwable) {
                if (committed) {
                    if (e is IllegalStateException) throw e
                    throw IllegalStateException(
                        "mitm-plaintext-delete-failed", e)
                }
                try {
                    if (backedCert) {
                        writeBytesAtomicOwnerOnly(
                            crt, readBoundedBytes(crtBak))
                    } else {
                        secureDelete(crt)
                    }
                    if (backedEnc) {
                        writeBytesAtomicOwnerOnly(
                            enc, readBoundedBytes(encBak))
                    } else {
                        secureDelete(enc)
                    }
                    if (backedLegacy) {
                        writeBytesAtomicOwnerOnly(
                            legacy, readBoundedBytes(keyBak))
                    } else {
                        secureDelete(legacy)
                    }
                    secureDelete(crtBak)
                    secureDelete(encBak)
                    secureDelete(keyBak)
                } catch (ignored: Throwable) {
                    // Backups stay for recoverPairBackup; never claim
                    // the failed save succeeded.
                }
                if (e is IllegalStateException) throw e
                throw IllegalStateException(
                    "mitm-cert-save-failed", e)
            } finally {
                Arrays.fill(blob, 0)
            }
        }
    }

    /**
     * One-time legacy migration. Call only after explicit user
     * confirmation. On any failure the legacy pair stays untouched
     * and a newly written encrypted file is removed.
     */
    @JvmStatic fun migrateLegacyPair(dir: File) {
        synchronized(LOCK) {
            val crt = certFile(dir)
            val enc = encFile(dir)
            val legacy = keyFile(dir)
            if (enc.isFile) {
                val current = statusForFiles(
                    crt, enc, legacy, System.currentTimeMillis())
                if ("ok".equals(current)) {
                    checkedDelete(legacy)
                    checkedDelete(File(dir, KEY_BAK_FILE))
                    checkedDelete(
                        File(dir, KEY_FILE + ".import-tmp"))
                    checkedDelete(
                        File(dir, KEY_BAK_FILE + ".import-tmp"))
                    if (!deleteMaterializedKey(dir)) {
                        throw IllegalStateException(
                            "mitm-plaintext-delete-failed")
                    }
                    return
                }
                throw IllegalStateException(
                    "encrypted-key-exists-invalid")
            }
            if (!crt.isFile || !legacy.isFile) {
                throw IllegalStateException("missing")
            }
            val certPem = readBoundedText(crt)
            val keyPem = readBoundedText(legacy)
            val legacyStatus = Profile.mitmCertStatus(
                certPem, keyPem, System.currentTimeMillis())
            if (!"ok".equals(legacyStatus)) {
                throw IllegalStateException(
                    legacyStatus ?: "key-parse")
            }
            val plain = keyPem.toByteArray(StandardCharsets.UTF_8)
            var wroteEnc = false
            var committed = false
            try {
                val blob = try {
                    wrap(plain, certPem, false)
                } finally {
                    Arrays.fill(plain, 0)
                }
                try {
                    writeBytesAtomicOwnerOnly(enc, blob)
                    wroteEnc = true
                } finally {
                    Arrays.fill(blob, 0)
                }
                val migratedStatus = statusForFiles(
                    crt, enc, legacy, System.currentTimeMillis())
                if (!"ok".equals(migratedStatus) ||
                    readKeyPemFromFiles(crt, enc) != keyPem) {
                    throw IllegalStateException(
                        migratedStatus ?: "key-decrypt-failed")
                }
                committed = true
                checkedDelete(legacy)
                checkedDelete(File(dir, KEY_BAK_FILE))
                checkedDelete(File(dir, KEY_FILE + ".import-tmp"))
                checkedDelete(
                    File(dir, KEY_BAK_FILE + ".import-tmp"))
                if (!deleteMaterializedKey(dir)) {
                    throw IllegalStateException(
                        "mitm-plaintext-delete-failed")
                }
            } catch (e: Throwable) {
                if (committed) {
                    if (e is IllegalStateException) throw e
                    throw IllegalStateException(
                        "mitm-plaintext-delete-failed", e)
                }
                if (wroteEnc && legacy.isFile) secureDelete(enc)
                if (e is IllegalStateException) throw e
                throw IllegalStateException(
                    "mitm-cert-migration-failed", e)
            }
        }
    }

    /**
     * Crash recovery for pair replacement. A usable live pair wins
     * and stale backups/materialized plaintext are removed. A usable
     * backup pair is restored only when the live pair is not usable.
     * Call only while no MITM session is running.
     */
    @JvmStatic fun recoverPairBackup(dir: File): Boolean {
        synchronized(LOCK) {
            val crt = certFile(dir)
            val enc = encFile(dir)
            val legacy = keyFile(dir)
            val crtBak = File(dir, CERT_BAK_FILE)
            val encBak = File(dir, ENC_BAK_FILE)
            val keyBak = File(dir, KEY_BAK_FILE)
            val now = System.currentTimeMillis()
            if ("ok".equals(statusForFiles(crt, enc, legacy, now))) {
                // fix7 M-a: every cleanup delete is checked;
                // an undeleted backup/tmp/materialized key
                // is the named failure (the card then shows
                // it and reopening retries), never healthy.
                checkedDelete(crtBak)
                checkedDelete(encBak)
                checkedDelete(keyBak)
                checkedDelete(File(dir, CERT_BAK_FILE + ".tmp"))
                checkedDelete(File(dir, ENC_BAK_FILE + ".tmp"))
                checkedDelete(File(dir, KEY_BAK_FILE + ".tmp"))
                checkedDelete(File(dir, CERT_FILE + ".tmp"))
                checkedDelete(File(dir, ENC_FILE + ".tmp"))
                checkedDelete(File(dir, CERT_FILE + ".import-tmp"))
                checkedDelete(File(dir, ENC_FILE + ".import-tmp"))
                checkedDelete(File(dir, KEY_FILE + ".import-tmp"))
                checkedDelete(
                    File(dir, CERT_BAK_FILE + ".import-tmp"))
                checkedDelete(
                    File(dir, ENC_BAK_FILE + ".import-tmp"))
                checkedDelete(
                    File(dir, KEY_BAK_FILE + ".import-tmp"))
                if (!deleteMaterializedKey(dir)) {
                    throw IllegalStateException(
                        "mitm-plaintext-delete-failed")
                }
                return true
            }
            if (!crtBak.isFile ||
                (!encBak.isFile && !keyBak.isFile)) {
                return false
            }
            val backupStatus = statusForFiles(
                crtBak, encBak, keyBak, now)
            val backupLegacyStatus = if (encBak.isFile) {
                backupStatus
            } else {
                Profile.mitmCertStatus(
                    readBoundedText(crtBak),
                    readBoundedText(keyBak), now) ?: "key-parse"
            }
            if (!"ok".equals(backupStatus) &&
                !"ok".equals(backupLegacyStatus)) {
                return false
            }
            writeBytesAtomicOwnerOnly(
                crt, readBoundedBytes(crtBak))
            val restoredEncrypted = encBak.isFile
            if (restoredEncrypted) {
                writeBytesAtomicOwnerOnly(
                    enc, readBoundedBytes(encBak))
                // fix7 M-a: checked; a surviving plaintext
                // key beside the restored encrypted pair is
                // the named failure, retried on reopen.
                checkedDelete(legacy)
            } else {
                checkedDelete(enc)
                writeBytesAtomicOwnerOnly(
                    legacy, readBoundedBytes(keyBak))
            }
            checkedDelete(crtBak)
            checkedDelete(encBak)
            checkedDelete(keyBak)
            checkedDelete(File(dir, CERT_BAK_FILE + ".tmp"))
            checkedDelete(File(dir, ENC_BAK_FILE + ".tmp"))
            checkedDelete(File(dir, KEY_BAK_FILE + ".tmp"))
            checkedDelete(File(dir, CERT_FILE + ".tmp"))
            checkedDelete(File(dir, ENC_FILE + ".tmp"))
            checkedDelete(File(dir, CERT_FILE + ".import-tmp"))
            checkedDelete(File(dir, ENC_FILE + ".import-tmp"))
            checkedDelete(File(dir, KEY_FILE + ".import-tmp"))
            checkedDelete(File(dir, CERT_BAK_FILE + ".import-tmp"))
            checkedDelete(File(dir, ENC_BAK_FILE + ".import-tmp"))
            checkedDelete(File(dir, KEY_BAK_FILE + ".import-tmp"))
            if (restoredEncrypted) {
                if (!deleteMaterializedKey(dir)) {
                    throw IllegalStateException(
                        "mitm-plaintext-delete-failed")
                }
            } else {
                // The restored legacy key is the pair itself,
                // not a materialization: keep it for explicit
                // user-confirmed migration, delete only its tmp.
                checkedDelete(File(dir, KEY_FILE + ".tmp"))
            }
            return true
        }
    }

    /**
     * Deletes cert, encrypted key, legacy/materialized plaintext,
     * backups and the KeyStore wrap alias. Call only after explicit
     * user confirmation and while no session is running. Removing
     * the CA from Android trust store remains a system-settings
     * action; the UI must say so.
     */
    @JvmStatic fun deletePair(dir: File) {
        synchronized(LOCK) {
            var allDeleted = true
            for (name in PROTECTED_NAMES) {
                if (!secureDelete(File(dir, name))) {
                    allDeleted = false
                }
            }
            if (!allDeleted || PROTECTED_NAMES.any {
                    File(dir, it).exists()
                }) {
                // Keep the wrap alias while any encrypted
                // file may still need it; deletion is not
                // claimed until every protected file is gone.
                throw IllegalStateException(
                    "mitm-cert-delete-failed")
            }
            try {
                val ks = KeyStore.getInstance("AndroidKeyStore")
                ks.load(null)
                if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
            } catch (e: Exception) {
                throw IllegalStateException(
                    "mitm-cert-delete-failed", e)
            }
        }
    }

    private fun aad(certPem: String): ByteArray {
        val fingerprint = CertGen.info(certPem)?.fingerprint
        if (fingerprint.isNullOrEmpty()) {
            throw IllegalStateException("cert-parse")
        }
        return MAGIC + fingerprint.toByteArray(StandardCharsets.UTF_8)
    }

    private fun wrap(
        plain: ByteArray, certPem: String, encryptedExists: Boolean
    ): ByteArray {
        // fix6 M3: wrapping a pair that is about to
        // replace the old encrypted file may create a
        // fresh alias when the old one is gone (enc
        // file present, alias lost dead-ended
        // regeneration). An existing alias is reused;
        // unwrap still never creates one.
        // fix7 M-b: a present-but-unusable alias must not
        // dead-end regeneration either. Only a
        // permanently-invalidated key (here) or a
        // wrong-type entry (in key()) is deleted and
        // recreated, exactly once; transient KeyStore
        // errors stay fail-closed
        // mitm-keystore-unavailable. Wrap runs only on
        // explicit generate/migrate, before any live
        // file is touched, and an invalidated/wrong-type
        // alias already cannot decrypt the old pair, so
        // no usable pair is ever destroyed silently;
        // unwrap/status never delete the alias.
        var recreated = false
        while (true) {
            try {
                val cipher =
                    Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(
                    Cipher.ENCRYPT_MODE,
                    key(allowCreate = true,
                        recreateUnusable = true))
                cipher.updateAAD(aad(certPem))
                val iv = cipher.iv
                    ?: throw IllegalStateException(
                        "mitm-keystore-unavailable")
                if (iv.size != 12) {
                    throw IllegalStateException(
                        "mitm-keystore-unavailable")
                }
                val ct = cipher.doFinal(plain)
                val out = ByteArray(
                    MAGIC.size + 1 + iv.size + ct.size)
                System.arraycopy(
                    MAGIC, 0, out, 0, MAGIC.size)
                out[MAGIC.size] = iv.size.toByte()
                System.arraycopy(
                    iv, 0, out, MAGIC.size + 1, iv.size)
                System.arraycopy(
                    ct, 0, out, MAGIC.size + 1 + iv.size,
                    ct.size)
                return out
            } catch (e: IllegalStateException) {
                throw e
            } catch (e: Exception) {
                var invalidated = false
                var cause: Throwable? = e
                while (cause != null) {
                    if (cause is
                            KeyPermanentlyInvalidatedException) {
                        invalidated = true
                        break
                    }
                    cause = cause.cause
                }
                if (!invalidated || recreated) {
                    throw IllegalStateException(
                        "mitm-keystore-unavailable", e)
                }
                recreated = true
                deleteAliasForRecreate()
            }
        }
    }

    /** fix7 M-b: delete the unusable wrap alias so key()
     *  recreates it once. Failure is fail-closed. */
    private fun deleteAliasForRecreate() {
        try {
            val ks = KeyStore.getInstance("AndroidKeyStore")
            ks.load(null)
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
        } catch (e: Exception) {
            throw IllegalStateException(
                "mitm-keystore-unavailable", e)
        }
    }

    private fun unwrap(blob: ByteArray, certPem: String): ByteArray {
        try {
            if (blob.size <= MAGIC.size + 1 + 12 + 16) {
                throw IllegalStateException("key-decrypt-failed")
            }
            for (i in MAGIC.indices) {
                if (blob[i] != MAGIC[i]) {
                    throw IllegalStateException(
                        "key-decrypt-failed")
                }
            }
            val ivLen = blob[MAGIC.size].toInt() and 0xff
            if (ivLen != 12 ||
                blob.size <= MAGIC.size + 1 + ivLen + 16) {
                throw IllegalStateException("key-decrypt-failed")
            }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                key(allowCreate = false),
                GCMParameterSpec(128, blob, MAGIC.size + 1, ivLen))
            cipher.updateAAD(aad(certPem))
            return cipher.doFinal(
                blob, MAGIC.size + 1 + ivLen,
                blob.size - MAGIC.size - 1 - ivLen)
        } catch (e: IllegalStateException) {
            throw e
        } catch (e: Exception) {
            throw IllegalStateException("key-decrypt-failed", e)
        }
    }

    private fun key(
        allowCreate: Boolean,
        recreateUnusable: Boolean = false
    ): SecretKey {
        try {
            val ks = KeyStore.getInstance("AndroidKeyStore")
            ks.load(null)
            if (ks.containsAlias(ALIAS)) {
                val entry = ks.getEntry(ALIAS, null)
                    as? KeyStore.SecretKeyEntry
                // fix7 M-b: wrong-type entry (not a secret
                // key, or not AES) can never wrap/unwrap.
                // Only the wrap path (explicit generate/
                // migrate, recreateUnusable) deletes and
                // recreates it once below; unwrap/status
                // stay fail-closed and never delete it.
                if (entry == null ||
                        !"AES".equals(
                            entry.secretKey?.algorithm, true)) {
                    if (!recreateUnusable) {
                        throw IllegalStateException(
                            "mitm-keystore-unavailable")
                    }
                    ks.deleteEntry(ALIAS)
                } else {
                    return entry.secretKey
                }
            }
            if (!allowCreate) {
                throw IllegalStateException(
                    "mitm-keystore-unavailable")
            }
            val gen = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            gen.init(
                KeyGenParameterSpec.Builder(
                    ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or
                        KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(
                        KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setRandomizedEncryptionRequired(true)
                    .setUserAuthenticationRequired(false)
                    .setInvalidatedByBiometricEnrollment(false)
                    .build())
            return gen.generateKey()
        } catch (e: IllegalStateException) {
            throw e
        } catch (e: Exception) {
            throw IllegalStateException(
                "mitm-keystore-unavailable", e)
        }
    }

    private fun readBoundedBytes(file: File): ByteArray {
        if (!file.isFile || file.length() <= 0L ||
            file.length() > MAX_FILE_BYTES) {
            throw IOException("mitm-cert-file-size")
        }
        return file.readBytes()
    }

    private fun readBoundedText(file: File): String {
        if (!file.isFile) return ""
        return String(readBoundedBytes(file), StandardCharsets.UTF_8)
    }

    private fun ownerOnly(file: File) {
        file.setReadable(false, false)
        file.setReadable(true, true)
        file.setWritable(false, false)
        file.setWritable(true, true)
        file.setExecutable(false, false)
    }

    private fun syncDir(dir: File?) {
        if (dir == null) return
        try {
            java.io.RandomAccessFile(dir, "r").use {
                it.fd.sync()
            }
        } catch (ignored: Exception) {
            // File fsync already done; directory fsync is best effort
            // on Android filesystems that reject it.
        }
    }

    private fun writeBytesAtomicOwnerOnly(
        target: File, bytes: ByteArray
    ) {
        val parent = target.parentFile
            ?: throw IOException("mitm-cert-parent-missing")
        if (!parent.isDirectory && !parent.mkdirs()) {
            throw IOException("mitm-cert-parent-missing")
        }
        val tmp = File(parent, target.name + ".tmp")
        secureDelete(tmp)
        if (!tmp.createNewFile()) {
            throw IOException("mitm-cert-tmp-exists")
        }
        try {
            ownerOnly(tmp)
            FileOutputStream(tmp, false).use { out ->
                out.write(bytes)
                out.flush()
                out.fd.sync()
            }
            ownerOnly(tmp)
            if (!tmp.renameTo(target)) {
                throw IOException("mitm-cert-rename-failed")
            }
            ownerOnly(target)
            syncDir(parent)
        } catch (e: Exception) {
            secureDelete(tmp)
            throw e
        }
    }

    private fun secureDelete(file: File): Boolean {
        try {
            if (!file.exists()) return true
            if (!file.isFile) return false
            val len = file.length()
            if (len in 1..(1024L * 1024L)) {
                RandomAccessFile(file, "rw").use { raf ->
                    val zeros = ByteArray(8192)
                    var left = len
                    raf.seek(0)
                    while (left > 0) {
                        val n = minOf(left, zeros.size.toLong())
                            .toInt()
                        raf.write(zeros, 0, n)
                        left -= n.toLong()
                    }
                    raf.fd.sync()
                }
            }
            val deleted = file.delete()
            if (deleted) syncDir(file.parentFile)
            return deleted && !file.exists()
        } catch (e: Exception) {
            return false
        }
    }
}
