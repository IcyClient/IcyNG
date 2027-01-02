package com.ali.icyng

open class V269Test {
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
        @JvmStatic fun main(a: Array<String?>?) {
            // Feedback title/status must be redacted like body/log (v2.69:
            // a config link pasted into the title rode along unredacted).
            var link: String? = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#x"
            var r: String? = Feedback.buildReport(("broken " + link), "body", "2.69", "14", "arm64", ("connected " + link), "", false)
            check("feedback-title-link-redacted", (!((r)!!.contains("11111111-2222")) && !((r)!!.contains("example.com:443"))))
            check("feedback-status-link-redacted", (r)!!.contains("Status: connected vless://[redacted]"))
            var url: String? = Feedback.githubIssueUrl(("bug " + link), r)
            check("feedback-github-title-redacted", (!((url)!!.contains("11111111")) && !((url)!!.contains("example.com"))))
            var plain: String? = Feedback.buildReport("plain title", "hello", "2.69", "14", "arm64", "idle", "", false)
            check("feedback-plain-title-kept", (plain)!!.contains("Title: plain title"))
            // ShareProvider: canonical containment + extension allowlist.
            var root: java.nio.`file`.Path? = (java.nio.file.Paths.`get`("."))!!.toAbsolutePath()
            if (!(java.nio.file.Files.exists((root)!!.resolve("NOTICE.md")))) {
                root = java.nio.file.Paths.`get`("/home/hatch/workspace/projects/icyng/source")
            }
            var sp: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/src/main/java/com/ali/icyng/ShareProvider.kt")))!!, charset("UTF-8"))
            check("shareprovider-canonical", ((sp)!!.contains("getCanonicalPath") && (sp)!!.contains("dirPath + File.separator")))
            check("shareprovider-allowlist", ((sp)!!.contains("bad type") && (sp)!!.contains("endsWith(\".png\")")))
            check("shareprovider-no-absolute-prefix", !((sp)!!.contains("getAbsolutePath().startsWith")))
            // Version present in gradle (current pin lives in V270Test).
            var gradle: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/build.gradle")))!!, charset("UTF-8"))
            check("version-present", ((gradle)!!.contains("versionCode ") && (gradle)!!.contains("versionName '")))
            // Scan/Psiphon conflict stays explicit, no settled attribution.
            var code: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/src/main/java/com/ali/icyng/AetherEngine.kt")))!!, charset("UTF-8"))
            check("scan-pattng-like", (code)!!.contains("PattNG scan gate"))
            check("psiphon-present-unchanged", (code)!!.contains("libpsiphon.so"))
            (System.out)!!.println((((("V269Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
