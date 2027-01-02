package com.ali.icyng

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.Locale

/**
 * WebDAV backup transport (clean-room, original implementation).
 *
 * Pure JVM on purpose: no Android types, so this file can join the
 * PURE list in tests/run-tests.sh and its URL/auth/XML logic is
 * unit-testable off-device. Android-side wiring (encrypted Store)
 * goes through [SecretSettings]; see StoreSecretSettings in
 * TaskerPlugin.kt for the adapter.
 *
 * Security rules:
 *  - HTTPS only, unless the caller explicitly passes the cleartext
 *    opt-in flag (allowCleartextHttp). Note the app manifest /
 *    network security config still block cleartext at platform
 *    level until an integrator adds a scoped exception.
 *  - Only the existing password-encrypted backup envelope
 *    (Backup.encrypt) is ever uploaded; never a plaintext payload.
 *  - Credentials and the server URL are stored only via the
 *    encrypted Store secret API (Store.getSecretStr/setSecretStr,
 *    Keystore-backed). The webdav* keys are not in StoreData's
 *    BACKUP_SETTINGS allowlist, so they never leave in a backup
 *    export and can never be planted by a backup import.
 *  - Passwords / Authorization values never appear in toString,
 *    exception messages, or logs (this file does not log at all).
 *  - Redirects are never followed, so Basic credentials cannot be
 *    bounced to a different host by a 3xx response.
 *
 * All Client methods do blocking network IO: call off the main
 * thread.
 */
object WebDav {
    /** Remote layout under the configured base URL. */
    const val REMOTE_DIR: String = "icyng"
    const val REMOTE_BACKUP_FILE: String = "icyng/icyng-backup.txt"

    // Encrypted-Store keys (values stored via setSecretStr, i.e.
    // under "<key>Enc"; the plain key is removed by Store).
    const val KEY_URL: String = "webdavUrl"
    const val KEY_USER: String = "webdavUser"
    const val KEY_PASS: String = "webdavPass"
    // Non-secret explicit cleartext opt-in (plain bool setting).
    const val KEY_ALLOW_HTTP: String = "webdavAllowHttp"

    private const val MAX_XML_BYTES: Int = 2 * 1024 * 1024
    private const val MAX_HREFS: Int = 1000
    private const val CONNECT_TIMEOUT_MS: Int = 15_000
    private const val READ_TIMEOUT_MS: Int = 60_000

    /** Error with a message that is always safe to show/log: it
     *  carries only the method, HTTP status and a redacted URL. */
    class WebDavException(message: String) : Exception(message)

    /**
     * Connection settings. [baseUrl] must already be normalized
     * (see [normalizeBaseUrl]); Client re-validates defensively.
     * toString is redacted: scheme + host only, no path (a path
     * can embed a share token), no username, never the password.
     */
    class Config(
        val baseUrl: String,
        val username: String,
        val password: String,
        val allowCleartextHttp: Boolean = false,
    ) {
        override fun toString(): String {
            val host = try {
                val u = URI(baseUrl)
                (u.scheme ?: "?") + "://" + (u.host ?: "?")
            } catch (e: Exception) {
                "<invalid-url>"
            }
            return "WebDav.Config(base=$host, user=***, " +
                "password=***, allowCleartextHttp=$allowCleartextHttp)"
        }
    }

    /**
     * Persistence seam so this file stays Android-free. The app
     * adapter (StoreSecretSettings) binds get/setSecret to
     * Store.getSecretStr/setSecretStr (encrypted, fail-closed)
     * and get/setBool to Store.getBool/setBool.
     */
    interface SecretSettings {
        fun getSecret(key: String): String?
        fun setSecret(key: String, value: String): Boolean
        fun getBool(key: String, def: Boolean): Boolean
        fun setBool(key: String, value: Boolean)
    }

    /** Load saved settings, or null when no server is configured
     *  or the stored URL no longer validates. */
    fun loadSettings(settings: SecretSettings): Config? {
        val allowHttp = settings.getBool(KEY_ALLOW_HTTP, false)
        val rawUrl = settings.getSecret(KEY_URL)?.trim().orEmpty()
        if (rawUrl.isEmpty()) return null
        val normalized = normalizeBaseUrl(rawUrl, allowHttp)
            ?: return null
        return Config(
            baseUrl = normalized,
            username = settings.getSecret(KEY_USER).orEmpty(),
            password = settings.getSecret(KEY_PASS).orEmpty(),
            allowCleartextHttp = allowHttp,
        )
    }

    /** Validate + persist settings. Returns false (storing
     *  nothing new for the failing key) when the URL is invalid
     *  or the encrypted store refuses a write. */
    fun saveSettings(settings: SecretSettings, config: Config): Boolean {
        val normalized = normalizeBaseUrl(
            config.baseUrl, config.allowCleartextHttp) ?: return false
        if (basicAuthHeader(config.username, config.password) == null &&
            config.username.isNotEmpty()) return false
        // Atomic-enough (reaudit 58): snapshot the old values
        // and roll back on any failed write, so a partial
        // save never mixes a new URL with the old password
        // (or vice versa).
        val oldUrl = settings.getSecret(KEY_URL)
        val oldUser = settings.getSecret(KEY_USER)
        val oldPass = settings.getSecret(KEY_PASS)
        val oldHttp = settings.getBool(KEY_ALLOW_HTTP, false)
        fun rollback() {
            settings.setSecret(KEY_URL, oldUrl ?: "")
            settings.setSecret(KEY_USER, oldUser ?: "")
            settings.setSecret(KEY_PASS, oldPass ?: "")
            settings.setBool(KEY_ALLOW_HTTP, oldHttp)
        }
        if (!settings.setSecret(KEY_URL, normalized)) {
            rollback(); return false
        }
        if (!settings.setSecret(KEY_USER, config.username)) {
            rollback(); return false
        }
        if (!settings.setSecret(KEY_PASS, config.password)) {
            rollback(); return false
        }
        settings.setBool(KEY_ALLOW_HTTP, config.allowCleartextHttp)
        return true
    }

    /** Origin (scheme://host:port) of a normalized or raw
     *  base URL, or null when it does not parse. */
    fun originOf(url: String?): String? {
        val normalized = normalizeBaseUrl(url, true) ?: return null
        val uri = try { URI(normalized) } catch (e: Exception) {
            return null
        }
        val host = uri.host?.lowercase(Locale.ROOT) ?: return null
        val hostPart = if (host.contains(':')) "[$host]" else host
        val port = if (uri.port == -1) {
            if (uri.scheme == "https") 443 else 80
        } else uri.port
        return "${uri.scheme}://$hostPart:$port"
    }

    /**
     * Config from the settings-edit prompts. A blank entered
     * password keeps the stored one (the field is shown empty
     * with a "stored password kept" placeholder, never the
     * secret itself), so saving an edit cannot wipe it; a
     * non-blank entry replaces it. The cleartext opt-in is
     * likewise preserved from the stored config instead of
     * being silently reset. Pure, JVM-tested.
     */
    fun editedConfig(
        current: Config?, url: String?, user: String?,
        enteredPassword: String?,
    ): Config {
        val entered = enteredPassword ?: ""
        val newUrl = (url ?: "").trim()
        val newUser = (user ?: "").trim()
        // Reaudit 30: the stored password (and cleartext
        // opt-in) carry over ONLY for the same origin and
        // username; a changed server must never receive the
        // old server's password.
        val sameServer = current != null &&
            originOf(current.baseUrl) != null &&
            originOf(current.baseUrl) == originOf(newUrl) &&
            current.username == newUser
        return Config(
            baseUrl = newUrl,
            username = newUser,
            password = if (entered.isEmpty() && sameServer)
                current?.password ?: "" else entered,
            allowCleartextHttp = if (sameServer)
                current?.allowCleartextHttp ?: false else false,
        )
    }

    /** Forget all WebDAV settings (empty secret = cleared). */
    fun clearSettings(settings: SecretSettings): Boolean {
        var ok = settings.setSecret(KEY_URL, "")
        ok = settings.setSecret(KEY_USER, "") && ok
        ok = settings.setSecret(KEY_PASS, "") && ok
        settings.setBool(KEY_ALLOW_HTTP, false)
        return ok
    }

    // ------------------------------------------------------------ pure logic

    /**
     * Normalize a user-entered base URL, or null when invalid.
     * Requires https (http only with [allowCleartextHttp]), a
     * host, and no userinfo/query/fragment (credentials belong in
     * the username/password fields, never embedded in the URL).
     * Trailing slashes are stripped; scheme/host are lowercased.
     */
    fun normalizeBaseUrl(raw: String?, allowCleartextHttp: Boolean): String? {
        val text = raw?.trim().orEmpty()
        if (text.isEmpty() || text.length > 2048) return null
        if (text.any { it <= ' ' || it == '\\' || it == '"' }) return null
        val uri = try {
            URI(text)
        } catch (e: Exception) {
            return null
        }
        val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return null
        if (scheme != "https" && !(allowCleartextHttp && scheme == "http")) {
            return null
        }
        if (uri.userInfo != null || uri.query != null ||
            uri.fragment != null) return null
        var host = uri.host ?: return null
        if (host.isEmpty()) return null
        host = host.lowercase(Locale.ROOT)
            .removePrefix("[").removeSuffix("]")
        val port = uri.port
        if (port != -1 && (port < 1 || port > 65535)) return null
        val path = (uri.rawPath ?: "").trimEnd('/')
        if (path.split('/').any { it == ".." || it == "." }) return null
        // Percent-encoded traversal (reaudit 59): %2e%2e,
        // %2f, %5c and double-encoded forms must not escape
        // the base directory on a decoding server.
        for (segment in path.split('/')) {
            var decoded = segment
            repeat(3) {
                val next = decodeSegment(decoded)
                if (next == decoded) return@repeat
                decoded = next
                if (decoded == ".." || decoded == "." ||
                    decoded.contains('/') ||
                    decoded.contains('\\') ||
                    decoded.any { it < ' ' }) return null
            }
        }
        val hostPart = if (host.contains(':')) "[$host]" else host
        val portPart = if (port == -1) "" else ":$port"
        return "$scheme://$hostPart$portPart$path"
    }

    /**
     * Join a normalized [base] with a raw (unencoded) relative
     * [path]. Each segment is percent-encoded; "." / ".." /
     * empty / backslash / control-char segments are rejected so a
     * file name can never escape the configured base directory.
     * Pass raw names, not pre-encoded ones ("%20" becomes "%2520").
     * An empty path returns the base unchanged.
     */
    fun joinUrl(base: String, path: String?): String? {
        val rel = path?.trim().orEmpty().trim('/')
        if (rel.isEmpty()) return base
        if (rel.length > 1024) return null
        val out = StringBuilder(base)
        for (segment in rel.split('/')) {
            if (segment.isEmpty() || segment == "." ||
                segment == "..") return null
            if (segment.any { it < ' ' || it == '\\' }) return null
            out.append('/').append(encodeSegment(segment))
        }
        return out.toString()
    }

    private fun encodeSegment(segment: String): String {
        val bytes = segment.toByteArray(StandardCharsets.UTF_8)
        val sb = StringBuilder(bytes.size)
        for (b in bytes) {
            val c = (b.toInt() and 0xff).toChar()
            val unreserved = (c in 'A'..'Z') || (c in 'a'..'z') ||
                (c in '0'..'9') || c == '-' || c == '.' ||
                c == '_' || c == '~'
            if (unreserved) {
                sb.append(c)
            } else {
                sb.append('%')
                sb.append(String.format(
                    Locale.US, "%02X", b.toInt() and 0xff))
            }
        }
        return sb.toString()
    }

    /** Percent-decode one path segment (UTF-8); malformed input
     *  is returned as-is rather than throwing. */
    fun decodeSegment(segment: String): String {
        if (!segment.contains('%')) return segment
        val bytes = ByteArrayOutputStream(segment.length)
        var i = 0
        while (i < segment.length) {
            val c = segment[i]
            if (c == '%' && i + 2 < segment.length) {
                val hex = segment.substring(i + 1, i + 3)
                val v = hex.toIntOrNull(16)
                if (v != null) {
                    bytes.write(v)
                    i += 3
                    continue
                }
            }
            bytes.write(c.toString().toByteArray(StandardCharsets.UTF_8))
            i++
        }
        return String(bytes.toByteArray(), StandardCharsets.UTF_8)
    }

    /**
     * "Basic ..." Authorization header value, or null when the
     * username is unusable (contains ':' or control chars).
     * Empty username + empty password yields "" (no auth header
     * should be sent). Uses Backup's Base64 codec: java.util.Base64
     * needs API 26, minSdk is 24.
     */
    fun basicAuthHeader(username: String, password: String): String? {
        if (username.isEmpty() && password.isEmpty()) return ""
        if (username.contains(':')) return null
        if (username.any { it < ' ' } || password.any { it < ' ' }) {
            return null
        }
        val raw = "$username:$password"
            .toByteArray(StandardCharsets.UTF_8)
        val encoded = Backup.b64Encode(raw) ?: return null
        return "Basic $encoded"
    }

    /** URL with userinfo, query and fragment stripped, for safe
     *  inclusion in errors. Unparseable input becomes a marker. */
    fun redactUrl(url: String?): String {
        if (url.isNullOrEmpty()) return "<empty-url>"
        return try {
            val u = URI(url)
            val scheme = u.scheme ?: return "<invalid-url>"
            var host = u.host ?: return "<invalid-url>"
            host = host.removePrefix("[").removeSuffix("]")
            val hostPart = if (host.contains(':')) "[$host]" else host
            val portPart = if (u.port == -1) "" else ":${u.port}"
            "$scheme://$hostPart$portPart${u.rawPath ?: ""}"
        } catch (e: Exception) {
            "<invalid-url>"
        }
    }

    private val HREF_REGEX = Regex(
        "<(?:[A-Za-z0-9_.-]+:)?href(?:\\s[^>]*)?>([^<]*)" +
            "</(?:[A-Za-z0-9_.-]+:)?href\\s*>",
        RegexOption.IGNORE_CASE)

    /**
     * Extract <href> values from a PROPFIND multistatus body.
     * Namespace-prefix agnostic, XML entities decoded, result
     * capped. Oversized input is refused (empty list) instead of
     * being parsed unboundedly.
     */
    fun parsePropfindHrefs(xml: String?): List<String> {
        if (xml.isNullOrEmpty() || xml.length > MAX_XML_BYTES) {
            return emptyList()
        }
        val out = ArrayList<String>()
        for (m in HREF_REGEX.findAll(xml)) {
            val href = decodeXmlEntities(m.groupValues[1]).trim()
            if (href.isNotEmpty()) out.add(href)
            if (out.size >= MAX_HREFS) break
        }
        return out
    }

    fun decodeXmlEntities(text: String): String {
        if (!text.contains('&')) return text
        val sb = StringBuilder(text.length)
        var i = 0
        while (i < text.length) {
            val c = text[i]
            if (c == '&') {
                val semi = text.indexOf(';', i)
                if (semi > i && semi - i <= 10) {
                    val ent = text.substring(i + 1, semi)
                    val decoded: String? = when {
                        ent == "amp" -> "&"
                        ent == "lt" -> "<"
                        ent == "gt" -> ">"
                        ent == "quot" -> "\""
                        ent == "apos" -> "'"
                        ent.startsWith("#x") || ent.startsWith("#X") ->
                            ent.substring(2).toIntOrNull(16)
                                ?.let { codePointString(it) }
                        ent.startsWith("#") ->
                            ent.substring(1).toIntOrNull()
                                ?.let { codePointString(it) }
                        else -> null
                    }
                    if (decoded != null) {
                        sb.append(decoded)
                        i = semi + 1
                        continue
                    }
                }
            }
            sb.append(c)
            i++
        }
        return sb.toString()
    }

    private fun codePointString(cp: Int): String? {
        if (cp < 0 || cp > 0x10FFFF) return null
        return try {
            String(Character.toChars(cp))
        } catch (e: Exception) {
            null
        }
    }

    /** Display name of an href: last path segment, decoded.
     *  Collection hrefs (trailing slash) yield the collection
     *  name. Never returns a full URL. */
    fun hrefName(href: String?): String {
        val text = href?.trim().orEmpty()
            .substringBefore('?').substringBefore('#')
            .trimEnd('/')
        if (text.isEmpty()) return ""
        return decodeSegment(text.substringAfterLast('/'))
    }

    private val ETAG_REGEX = Regex(
        "<(?:[A-Za-z0-9_.-]+:)?getetag(?:\\s[^>]*)?>([^<]*)" +
            "</(?:[A-Za-z0-9_.-]+:)?getetag\\s*>",
        RegexOption.IGNORE_CASE)

    /** ETag from a PROPFIND body (reaudit 32), or null. */
    fun parseEtag(xml: String?): String? {
        if (xml.isNullOrEmpty() || xml.length > MAX_XML_BYTES) {
            return null
        }
        val m = ETAG_REGEX.find(xml) ?: return null
        val etag = decodeXmlEntities(m.groupValues[1]).trim()
        return etag.ifEmpty { null }
    }

    // ------------------------------------------------------------ backup glue

    /**
     * Build the encrypted backup envelope for [data] exactly like
     * the file export does (empty-backup refusal, checked encode,
     * encrypt, decrypt round-trip verify). The caller obtains
     * [data] from Store.exportSnapshot() and must have handled
     * the rescue-export confirmation for degraded views itself.
     * Throws IllegalArgumentException with a safe message.
     */
    fun buildEncryptedBackup(
        data: StoreData.Data?,
        backupPassword: String,
    ): String {
        if (data == null) {
            throw IllegalArgumentException("store not exportable")
        }
        if (StoreData.isEmptyBackup(data)) {
            throw IllegalArgumentException("empty backup refused")
        }
        val payload = StoreData.encodeChecked(data)
            ?: throw IllegalArgumentException("backup encode failed")
        val envelope = Backup.encrypt(backupPassword, payload, 0L)
            ?: throw IllegalArgumentException("backup encrypt failed")
        if (!Backup.verifyExportRoundtrip(
                backupPassword, envelope, payload)) {
            throw IllegalArgumentException(
                "backup envelope roundtrip failed")
        }
        return envelope
    }

    /**
     * Decrypt + validate a downloaded envelope into backup data,
     * mirroring the file-import checks. This deliberately does
     * NOT apply the import: the integrator must show the same
     * preview/confirm as file import and then apply through
     * MainActivity.applyBackupImport / Store.importBackupAtomic.
     */
    fun decryptDownloadedBackup(
        envelope: String,
        backupPassword: String,
    ): StoreData.Data {
        val payload = Backup.decrypt(
            backupPassword, envelope.trim(),
            System.currentTimeMillis())
            ?: throw IllegalArgumentException("backup decrypt failed")
        if (StoreData.isCorrupt(payload)) {
            throw IllegalArgumentException("corrupt backup")
        }
        val incoming = StoreData.decode(payload)
            ?: throw IllegalArgumentException("corrupt backup")
        StoreData.sanitizeBackupImport(incoming)
        if (StoreData.isEmptyBackup(incoming)) {
            throw IllegalArgumentException("empty backup")
        }
        if (incoming.futureVersion) {
            throw IllegalArgumentException(
                "backup from a newer version")
        }
        return incoming
    }

    /** Upload [data] as the encrypted backup; returns the remote
     *  path written. Blocking IO. */
    fun uploadBackup(
        client: Client,
        data: StoreData.Data?,
        backupPassword: String,
    ): String {
        val envelope = buildEncryptedBackup(data, backupPassword)
        client.ensureCollection(REMOTE_DIR)
        client.upload(
            REMOTE_BACKUP_FILE,
            envelope.toByteArray(StandardCharsets.UTF_8),
            "text/plain; charset=utf-8")
        return REMOTE_BACKUP_FILE
    }

    /** Download and shape-validate the encrypted backup envelope.
     *  Does not decrypt or apply anything. Blocking IO. */
    fun downloadBackupEnvelope(client: Client): String {
        val bytes = client.download(
            REMOTE_BACKUP_FILE, Backup.MAX_ENVELOPE_CHARS)
        val text = String(bytes, StandardCharsets.UTF_8).trim()
        if (!Backup.isBackup(text)) {
            throw WebDavException(
                "webdav download is not an IcyNG backup envelope")
        }
        return text
    }

    // ------------------------------------------------------------ client

    /**
     * Minimal original WebDAV client over HttpURLConnection:
     * PROPFIND / MKCOL / PUT / GET with preemptive Basic auth
     * (HTTPS unless explicitly opted out in [Config]).
     */
    class Client(private val config: Config) {
        private val base: String =
            normalizeBaseUrl(config.baseUrl, config.allowCleartextHttp)
                ?: throw IllegalArgumentException(
                    "invalid WebDAV base URL: " +
                        redactUrl(config.baseUrl))
        private val authHeader: String? =
            basicAuthHeader(config.username, config.password)

        init {
            if (authHeader == null) {
                throw IllegalArgumentException(
                    "invalid WebDAV username")
            }
        }

        /** PROPFIND Depth:0 on the base; true on 200/207. */
        fun testConnection(): Boolean {
            val resp = request("PROPFIND", "", propfindBody(), 0,
                MAX_XML_BYTES)
            return resp.status == 200 || resp.status == 207
        }

        /** Names directly under [path] ("" = base). The entry for
         *  the collection itself, when the server includes it, is
         *  filtered out by name. */
        fun list(path: String = ""): List<String> {
            val resp = request("PROPFIND", path, propfindBody(), 1,
                MAX_XML_BYTES)
            if (resp.status != 200 && resp.status != 207) {
                throw failure("PROPFIND", path, resp.status)
            }
            val selfName = hrefName(
                joinUrl(base, path) ?: base)
            val names = LinkedHashSet<String>()
            for (href in parsePropfindHrefs(
                String(resp.body, StandardCharsets.UTF_8))) {
                val name = hrefName(href)
                if (name.isNotEmpty() && name != selfName) {
                    names.add(name)
                }
            }
            return ArrayList(names)
        }

        /** Create [path] and any missing parents. An existing
         *  collection (405, or 201/200) is success. */
        fun ensureCollection(path: String): Boolean {
            val rel = path.trim().trim('/')
            if (rel.isEmpty()) return true
            var current = ""
            for (segment in rel.split('/')) {
                current = if (current.isEmpty()) segment
                    else "$current/$segment"
                val resp = request("MKCOL", current, null, -1, 4096)
                when (resp.status) {
                    200, 201, 204, 405 -> Unit
                    else -> throw failure("MKCOL", current, resp.status)
                }
            }
            return true
        }

        fun upload(
            path: String,
            bytes: ByteArray,
            contentType: String = "application/octet-stream",
        ) {
            // Reaudit 32: never blind-overwrite. Read the
            // current ETag, PUT with If-Match (or
            // If-None-Match:* when absent), then verify the
            // stored bytes match what was uploaded.
            var etag: String? = null
            var exists = false
            val probe = request("PROPFIND", path,
                propfindBody(), 0, MAX_XML_BYTES)
            if (probe.status == 200 || probe.status == 207) {
                exists = true
                etag = parseEtag(
                    String(probe.body, StandardCharsets.UTF_8))
                    ?: probe.headers["etag"]
            } else if (probe.status != 404) {
                throw failure("PROPFIND", path, probe.status)
            }
            val extra = LinkedHashMap<String, String>()
            if (exists && !etag.isNullOrEmpty()) {
                extra["If-Match"] = etag
            } else if (!exists) {
                extra["If-None-Match"] = "*"
            }
            // Exists but server gave no ETag: the post-upload
            // byte verify below still catches a torn/foreign
            // write; a concurrent overwrite race on such a
            // server cannot be fully excluded.
            val resp = request("PUT", path, bytes, -1, 4096,
                contentType, extra)
            if (resp.status == 412) {
                throw WebDavException(
                    "webdav PUT conflict: remote backup " +
                    "changed (ETag mismatch)")
            }
            if (resp.status !in 200..299) {
                throw failure("PUT", path, resp.status)
            }
            val back = download(path, bytes.size)
            if (!back.contentEquals(bytes)) {
                throw WebDavException(
                    "webdav PUT verify failed: stored backup " +
                    "does not match uploaded bytes")
            }
        }

        /** Download at most [maxBytes]; larger bodies are refused
         *  instead of being buffered unboundedly. */
        fun download(path: String, maxBytes: Int): ByteArray {
            val resp = request("GET", path, null, -1, maxBytes)
            if (resp.status != 200) {
                throw failure("GET", path, resp.status)
            }
            return resp.body
        }

        private fun propfindBody(): ByteArray =
            ("<?xml version=\"1.0\" encoding=\"utf-8\"?>" +
                "<propfind xmlns=\"DAV:\"><prop>" +
                "<resourcetype/><getetag/></prop></propfind>")
                .toByteArray(StandardCharsets.UTF_8)

        private fun failure(
            method: String,
            path: String,
            status: Int,
        ): WebDavException {
            val url = joinUrl(base, path) ?: base
            return WebDavException(
                "webdav $method failed: HTTP $status " +
                    "(${redactUrl(url)})")
        }

        private class Response(
            val status: Int,
            val body: ByteArray,
            val headers: Map<String, String> = emptyMap(),
        )

        private fun request(
            method: String,
            path: String,
            body: ByteArray?,
            depth: Int,
            maxResponseBytes: Int,
            contentType: String = "application/xml; charset=utf-8",
            extraHeaders: Map<String, String> = emptyMap(),
        ): Response {
            val urlText = joinUrl(base, path)
                ?: throw IllegalArgumentException(
                    "invalid WebDAV path")
            // Connect gate (reaudit 29): while connecting,
            // defer; while connected, ride the session SOCKS
            // so credentials/IP/DNS never go direct mid-VPN.
            if (Updater.fetchBlockedConnecting) {
                throw WebDavException(
                    "webdav $method deferred while connecting")
            }
            val socksPort = Updater.sessionSocksPort
            return if (socksPort > 0) {
                requestViaSocks(method, path, urlText, body,
                    depth, maxResponseBytes, contentType,
                    extraHeaders, socksPort)
            } else {
                requestDirect(method, path, urlText, body,
                    depth, maxResponseBytes, contentType,
                    extraHeaders)
            }
        }

        private fun requestHeaders(
            body: ByteArray?,
            depth: Int,
            contentType: String,
            extraHeaders: Map<String, String>,
        ): LinkedHashMap<String, String> {
            val headers = LinkedHashMap<String, String>()
            headers["User-Agent"] = "IcyNG-WebDAV"
            headers["Accept"] = "*/*"
            if (!authHeader.isNullOrEmpty()) {
                headers["Authorization"] = authHeader!!
            }
            if (depth >= 0) headers["Depth"] = depth.toString()
            if (body != null) headers["Content-Type"] = contentType
            headers.putAll(extraHeaders)
            return headers
        }

        /** HTTP exchange over the session SOCKS (domain form,
         *  ephemeral pair) via Health.socksConnect; TLS with
         *  hostname verification for https. Redirects are
         *  never followed. */
        private fun requestViaSocks(
            method: String,
            path: String,
            urlText: String,
            body: ByteArray?,
            depth: Int,
            maxResponseBytes: Int,
            contentType: String,
            extraHeaders: Map<String, String>,
            socksPort: Int,
        ): Response {
            val uri = URI(urlText)
            val https = uri.scheme.equals("https", true)
            val host = uri.host ?: throw WebDavException(
                "webdav $method failed: no host")
            val port = if (uri.port > 0) uri.port
                else if (https) 443 else 80
            val reqPath = (uri.rawPath?.ifEmpty { "/" } ?: "/")
            var sock: java.net.Socket? = null
            try {
                sock = Health.socksConnect(socksPort,
                    Updater.sessionSocksUser,
                    Updater.sessionSocksPass, host, port,
                    CONNECT_TIMEOUT_MS)
                var conn: java.net.Socket = sock!!
                if (https) {
                    val factory = javax.net.ssl
                        .SSLSocketFactory.getDefault()
                        as javax.net.ssl.SSLSocketFactory
                    val tls = factory.createSocket(
                        sock, host, port, true)
                        as javax.net.ssl.SSLSocket
                    val params = tls.sslParameters
                    params.endpointIdentificationAlgorithm =
                        "HTTPS"
                    if (!host.contains(':') &&
                        !host.matches(Regex("[0-9.]+"))) {
                        params.serverNames = listOf(
                            javax.net.ssl.SNIHostName(host))
                    }
                    tls.sslParameters = params
                    tls.soTimeout = READ_TIMEOUT_MS
                    tls.startHandshake()
                    conn = tls
                }
                conn.soTimeout = READ_TIMEOUT_MS
                val out = conn.getOutputStream()
                val req = StringBuilder()
                req.append(method).append(' ').append(reqPath)
                    .append(" HTTP/1.1\r\n")
                req.append("Host: ").append(
                    Health.hostHeader(host,
                        if (uri.port > 0) port else 0))
                    .append("\r\n")
                for ((k, v) in requestHeaders(body, depth,
                        contentType, extraHeaders)) {
                    req.append(k).append(": ").append(v)
                        .append("\r\n")
                }
                if (body != null) {
                    req.append("Content-Length: ")
                        .append(body.size).append("\r\n")
                }
                req.append("Connection: close\r\n\r\n")
                out.write(req.toString()
                    .toByteArray(StandardCharsets.UTF_8))
                if (body != null) out.write(body)
                out.flush()
                val input = java.io.BufferedInputStream(
                    conn.getInputStream())
                val statusLine = readHttpLine(input)
                val status = statusLine.split(' ')
                    .getOrNull(1)?.toIntOrNull()
                    ?: throw WebDavException(
                        "webdav $method failed: bad status")
                if (status in 300..399) {
                    throw failure(method, path, status)
                }
                val headers = LinkedHashMap<String, String>()
                var contentLength = -1L
                var chunked = false
                while (true) {
                    val line = readHttpLine(input)
                    if (line.isEmpty()) break
                    val colon = line.indexOf(':')
                    if (colon <= 0) continue
                    val k = line.substring(0, colon).trim()
                        .lowercase(Locale.ROOT)
                    val v = line.substring(colon + 1).trim()
                    headers[k] = v
                    if (k == "content-length") {
                        contentLength = v.toLongOrNull() ?: -1L
                    } else if (k == "transfer-encoding" &&
                        v.equals("chunked", true)) {
                        chunked = true
                    }
                }
                val bytes = when {
                    status == 204 || status == 205 ||
                        method == "HEAD" -> ByteArray(0)
                    chunked -> readChunkedCapped(
                        input, maxResponseBytes, method)
                    contentLength >= 0 -> {
                        if (contentLength > maxResponseBytes) {
                            throw WebDavException(
                                "webdav $method response too " +
                                "large (> $maxResponseBytes bytes)")
                        }
                        val buf = ByteArray(
                            contentLength.toInt())
                        var off = 0
                        while (off < buf.size) {
                            val n = input.read(
                                buf, off, buf.size - off)
                            if (n < 0) throw WebDavException(
                                "webdav $method truncated")
                            off += n
                        }
                        buf
                    }
                    else -> readCapped(
                        input, maxResponseBytes, method)
                }
                return Response(status, bytes, headers)
            } catch (e: WebDavException) {
                throw e
            } catch (e: Exception) {
                throw WebDavException(
                    "webdav $method failed: " +
                        "${e.javaClass.simpleName} " +
                        "(${redactUrl(urlText)})")
            } finally {
                try { sock?.close() } catch (ignored: Exception) {
                }
            }
        }

        private fun readHttpLine(
            input: java.io.InputStream,
        ): String {
            val sb = StringBuilder()
            while (true) {
                val b = input.read()
                if (b < 0 || b == '\n'.code) break
                if (b != '\r'.code) sb.append(b.toChar())
                if (sb.length > 8192) throw WebDavException(
                    "webdav response line too long")
            }
            return sb.toString()
        }

        private fun readChunkedCapped(
            input: java.io.InputStream,
            maxBytes: Int,
            method: String,
        ): ByteArray {
            val out = ByteArrayOutputStream()
            while (true) {
                val sizeLine = readHttpLine(input)
                    .substringBefore(';').trim()
                val size = sizeLine.toIntOrNull(16)
                    ?: throw WebDavException(
                        "webdav $method bad chunk")
                if (size == 0) {
                    while (readHttpLine(input).isNotEmpty()) {
                    }
                    break
                }
                if (out.size() + size > maxBytes) {
                    throw WebDavException(
                        "webdav $method response too large " +
                        "(> $maxBytes bytes)")
                }
                var left = size
                val buf = ByteArray(8192)
                while (left > 0) {
                    val n = input.read(buf, 0,
                        minOf(buf.size, left))
                    if (n < 0) throw WebDavException(
                        "webdav $method truncated")
                    out.write(buf, 0, n)
                    left -= n
                }
                readHttpLine(input)
            }
            return out.toByteArray()
        }

        private fun requestDirect(
            method: String,
            path: String,
            urlText: String,
            body: ByteArray?,
            depth: Int,
            maxResponseBytes: Int,
            contentType: String,
            extraHeaders: Map<String, String>,
        ): Response {
            var conn: HttpURLConnection? = null
            val epochAtStart = Updater.fetchEpoch
            var cancelFetch: Runnable? = null
            try {
                conn = URL(urlText).openConnection()
                    as HttpURLConnection
                cancelFetch = Health.registerDirectFetch(
                    object : Runnable {
                        override fun run() {
                            try { conn?.disconnect() }
                            catch (ignored: Throwable) {
                            }
                        }
                    })
                if (Updater.fetchBlockedConnecting ||
                    Updater.sessionSocksPort > 0 ||
                    Updater.fetchEpoch != epochAtStart) {
                    throw WebDavException(
                        "webdav $method deferred while connecting")
                }
                conn.instanceFollowRedirects = false
                conn.connectTimeout = CONNECT_TIMEOUT_MS
                conn.readTimeout = READ_TIMEOUT_MS
                conn.requestMethod = method
                for ((k, v) in requestHeaders(body, depth,
                        contentType, extraHeaders)) {
                    conn.setRequestProperty(k, v)
                }
                if (body != null) {
                    conn.doOutput = true
                    conn.setFixedLengthStreamingMode(body.size)
                    conn.outputStream.use { it.write(body) }
                }
                val status = conn.responseCode
                if (status in 300..399) {
                    throw failure(method, path, status)
                }
                val headers = LinkedHashMap<String, String>()
                for ((k, v) in conn.headerFields) {
                    if (k != null && !v.isNullOrEmpty()) {
                        headers[k.lowercase(Locale.ROOT)] = v[0]
                    }
                }
                val stream: InputStream? = try {
                    if (status >= 400) conn.errorStream
                    else conn.inputStream
                } catch (e: Exception) {
                    null
                }
                val bytes = if (stream == null) ByteArray(0)
                    else readCapped(stream, maxResponseBytes,
                        method)
                if (status in 200..299 && status != 204 &&
                    status != 205 && method != "HEAD" &&
                    !Updater.downloadComplete(
                        bytes.size.toLong(),
                        conn.contentLengthLong)) {
                    throw WebDavException(
                        "webdav $method truncated")
                }
                return Response(status, bytes, headers)
            } catch (e: WebDavException) {
                throw e
            } catch (e: IllegalArgumentException) {
                throw e
            } catch (e: Exception) {
                throw WebDavException(
                    "webdav $method failed: " +
                        "${e.javaClass.simpleName} " +
                        "(${redactUrl(urlText)})")
            } finally {
                Health.unregisterDirectFetch(cancelFetch)
                try {
                    conn?.disconnect()
                } catch (ignored: Exception) {
                }
            }
        }

        private fun readCapped(
            stream: InputStream,
            maxBytes: Int,
            method: String,
        ): ByteArray {
            stream.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(8192)
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > maxBytes) {
                        throw WebDavException(
                            "webdav $method response too large " +
                                "(> $maxBytes bytes)")
                    }
                    out.write(buf, 0, n)
                }
                return out.toByteArray()
            }
        }
    }
}
