package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/**
 * Slice B parity tests: WebDAV (direct pure-logic calls; WebDav.kt
 * is Android-free and belongs in the PURE list of
 * tests/run-tests.sh) plus guard checks for the Tasker plugin /
 * install deeplink / TV manifest wiring, whose Android glue
 * cannot compile in the pure JVM suite. The Tasker bundle
 * validation logic itself is extracted pure (Map in/out) in
 * TaskerPluginLogic; these guards pin its rules in source until
 * it is split into its own pure file for direct calls.
 * Synthetic values only.
 */
object PattngParityWebDavTaskerTest {
    private var passed = 0
    private var failed = 0

    private fun check(name: String, cond: Boolean) {
        if (cond) {
            passed++
            println("PASS $name")
        } else {
            failed++
            println("FAIL $name")
        }
    }

    private fun read(path: String): String =
        String(Files.readAllBytes(Paths.get(path)), Charsets.UTF_8)

    private class FakeSettings : WebDav.SecretSettings {
        val secrets = LinkedHashMap<String, String>()
        val bools = LinkedHashMap<String, Boolean>()
        override fun getSecret(key: String): String? = secrets[key]
        override fun setSecret(key: String, value: String): Boolean {
            secrets[key] = value
            return true
        }
        override fun getBool(key: String, def: Boolean): Boolean =
            bools[key] ?: def
        override fun setBool(key: String, value: Boolean) {
            bools[key] = value
        }
    }

    @JvmStatic
    fun main(args: Array<String?>?) {
        // ---- WebDAV base URL normalization
        check(
            "webdav-url-https-normalized",
            WebDav.normalizeBaseUrl(
                "HTTPS://Example.COM:8443/dav/files/", false) ==
                "https://example.com:8443/dav/files")
        check(
            "webdav-url-http-refused-by-default",
            WebDav.normalizeBaseUrl(
                "http://example.com/dav", false) == null)
        check(
            "webdav-url-http-only-with-opt-in",
            WebDav.normalizeBaseUrl(
                "http://example.com/dav", true) ==
                "http://example.com/dav")
        check(
            "webdav-url-userinfo-refused",
            WebDav.normalizeBaseUrl(
                "https://user:secret@example.com/dav", false) == null)
        check(
            "webdav-url-query-refused",
            WebDav.normalizeBaseUrl(
                "https://example.com/dav?token=abc", false) == null)
        check(
            "webdav-url-no-host-refused",
            WebDav.normalizeBaseUrl("https:///dav", false) == null)
        check(
            "webdav-url-dotdot-refused",
            WebDav.normalizeBaseUrl(
                "https://example.com/dav/../etc", false) == null)
        check(
            "webdav-url-empty-refused",
            WebDav.normalizeBaseUrl("  ", false) == null)

        // ---- WebDAV path joining / encoding
        val base = "https://example.com/dav"
        check(
            "webdav-join-basic",
            WebDav.joinUrl(base, "icyng/icyng-backup.txt") ==
                "https://example.com/dav/icyng/icyng-backup.txt")
        check(
            "webdav-join-encodes-segment",
            WebDav.joinUrl(base, "my backup #1.txt") ==
                "https://example.com/dav/my%20backup%20%231.txt")
        check(
            "webdav-join-empty-is-base",
            WebDav.joinUrl(base, "") == base &&
                WebDav.joinUrl(base, "/") == base)
        check(
            "webdav-join-dotdot-refused",
            WebDav.joinUrl(base, "../secret") == null &&
                WebDav.joinUrl(base, "a/../../b") == null)
        check(
            "webdav-join-backslash-refused",
            WebDav.joinUrl(base, "a\\b") == null)
        check(
            "webdav-decode-segment",
            WebDav.decodeSegment("my%20backup%20%231.txt") ==
                "my backup #1.txt")

        // ---- Basic auth + redaction
        check(
            "webdav-basic-auth-header",
            WebDav.basicAuthHeader("user", "pass") ==
                "Basic dXNlcjpwYXNz")
        check(
            "webdav-basic-auth-empty",
            WebDav.basicAuthHeader("", "") == "")
        check(
            "webdav-basic-auth-colon-user-refused",
            WebDav.basicAuthHeader("us:er", "pass") == null)
        val config = WebDav.Config(
            "https://example.com/dav/share-token-xyz",
            "alice@example.com", "hunter2-secret", false)
        val shown = config.toString()
        check(
            "webdav-config-tostring-redacted",
            shown.contains("https://example.com") &&
                !shown.contains("hunter2-secret") &&
                !shown.contains("alice@example.com") &&
                !shown.contains("share-token-xyz"))
        check(
            "webdav-redact-url",
            WebDav.redactUrl(
                "https://user:secret@example.com:8443/dav/f.txt" +
                    "?token=abc#frag") ==
                "https://example.com:8443/dav/f.txt")
        check(
            "webdav-redact-url-invalid",
            WebDav.redactUrl("not a url") == "<invalid-url>")

        // ---- PROPFIND href parsing
        val xml = """<?xml version="1.0"?>
            <D:multistatus xmlns:D="DAV:">
              <D:response><D:href>/dav/icyng/</D:href></D:response>
              <D:response><D:href>/dav/icyng/icyng-backup.txt</D:href></D:response>
              <response><href>/dav/icyng/a&amp;b%20c.txt</href></response>
              <lp1:response xmlns:lp1="DAV:"><lp1:href>/dav/icyng/&#65;.txt</lp1:href></lp1:response>
            </D:multistatus>"""
        val hrefs = WebDav.parsePropfindHrefs(xml)
        check(
            "webdav-propfind-hrefs",
            hrefs == listOf(
                "/dav/icyng/",
                "/dav/icyng/icyng-backup.txt",
                "/dav/icyng/a&b%20c.txt",
                "/dav/icyng/A.txt"))
        check(
            "webdav-href-name",
            WebDav.hrefName("/dav/icyng/") == "icyng" &&
                WebDav.hrefName("/dav/icyng/a%20b.txt") == "a b.txt" &&
                WebDav.hrefName("") == "")
        check(
            "webdav-propfind-empty",
            WebDav.parsePropfindHrefs(null).isEmpty() &&
                WebDav.parsePropfindHrefs("<html/>").isEmpty())

        // ---- Settings persistence goes through the secret seam
        val fake = FakeSettings()
        check(
            "webdav-settings-save",
            WebDav.saveSettings(
                fake,
                WebDav.Config(
                    "https://example.com/dav/", "user", "pass",
                    false)))
        check(
            "webdav-settings-stored-as-secrets",
            fake.secrets[WebDav.KEY_URL] ==
                "https://example.com/dav" &&
                fake.secrets[WebDav.KEY_USER] == "user" &&
                fake.secrets[WebDav.KEY_PASS] == "pass" &&
                fake.bools[WebDav.KEY_ALLOW_HTTP] == false)
        val loaded = WebDav.loadSettings(fake)
        check(
            "webdav-settings-load",
            loaded != null &&
                loaded.baseUrl == "https://example.com/dav" &&
                loaded.username == "user" &&
                loaded.password == "pass" &&
                !loaded.allowCleartextHttp)
        check(
            "webdav-settings-invalid-url-not-saved",
            !WebDav.saveSettings(
                FakeSettings(),
                WebDav.Config(
                    "http://example.com/dav", "user", "pass",
                    false)))
        check(
            "webdav-settings-clear",
            WebDav.clearSettings(fake) &&
                WebDav.loadSettings(fake) == null)

        // ---- Encrypted backup envelope glue (existing format)
        val data = StoreData.Data()
        data.settings?.put("theme", "s:teal")
        val envelope = WebDav.buildEncryptedBackup(
            data, "correct-horse-42")
        check(
            "webdav-backup-envelope-is-backup",
            Backup.isBackup(envelope))
        val restored = WebDav.decryptDownloadedBackup(
            envelope, "correct-horse-42")
        check(
            "webdav-backup-roundtrip",
            restored.settings?.get("theme") == "s:teal")
        var wrongPasswordRefused = false
        try {
            WebDav.decryptDownloadedBackup(
                envelope, "wrong-password-42")
        } catch (e: Exception) {
            wrongPasswordRefused = true
        }
        check("webdav-backup-wrong-password", wrongPasswordRefused)
        var emptyRefused = false
        try {
            WebDav.buildEncryptedBackup(
                StoreData.Data(), "correct-horse-42")
        } catch (e: Exception) {
            emptyRefused = true
        }
        check("webdav-backup-empty-refused", emptyRefused)

        // ---- Tasker / install / TV wiring guards (Android glue)
        val plugin = read(
            "app/src/main/java/com/ali/icyng/TaskerPlugin.kt")
        val manifest = read("app/src/main/AndroidManifest.xml")
        check(
            "tasker-edit-and-fire-actions",
            plugin.contains(
                "com.twofortyfouram.locale.intent.action" +
                    ".EDIT_SETTING") &&
                plugin.contains(
                    "com.twofortyfouram.locale.intent.action" +
                        ".FIRE_SETTING") &&
                manifest.contains(
                    "com.twofortyfouram.locale.intent.action" +
                        ".EDIT_SETTING") &&
                manifest.contains(
                    "com.twofortyfouram.locale.intent.action" +
                        ".FIRE_SETTING"))
        check(
            "tasker-bundle-validation-rules",
            plugin.contains("fun validate(") &&
                plugin.contains("contains(\"://\")") &&
                plugin.contains("ACTION_SELECT") &&
                plugin.contains("exactly one of profile id"))
        check(
            "tasker-never-sends-profile-link",
            plugin.contains("putExtra(\"profileId\", profileId)") &&
                !plugin.contains("putExtra(\"link\"") &&
                !plugin.contains("rawLink"))
        check(
            "tasker-ambiguous-name-aborts",
            plugin.contains("if (found != null) return null"))
        check(
            "install-link-https-only",
            read("app/src/main/java/com/ali/icyng/InstallLinkLogic.kt")
                    .contains("object InstallLinkLogic") &&
                read("app/src/main/java/com/ali/icyng/InstallLinkLogic.kt")
                    .contains("\"https\".equals(uri.scheme") &&
                manifest.contains("android:scheme=\"icyng\"") &&
                manifest.contains("android:host=\"install\""))
        check(
            "tv-leanback-manifest",
            manifest.contains("android.software.leanback") &&
                manifest.contains("LEANBACK_LAUNCHER") &&
                manifest.contains("android:banner=") &&
                manifest.contains(
                    "android.hardware.touchscreen"))
        check(
            "query-all-packages-parity",
            manifest.contains(
                "android.permission.QUERY_ALL_PACKAGES\"") &&
                manifest.contains("Permissions"))

        println("RESULT passed=$passed failed=$failed")
        println(
            "PattngParityWebDavTaskerTest $passed/" +
                "${passed + failed} " +
                if (failed == 0) "PASS" else "FAIL")
        if (failed > 0) System.exit(1)
    }
}
