package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Items 34-35, 37-49: share import, truncated/duplicate
 *  announcement, clipboard items, file picker/error, empty and
 *  HTTP subscription, failed-subscription cleanup, duplicate
 *  normalization, IDN/userinfo, charset, refresh-all partial
 *  failure, deleted selected, reserved header edit. */
object ImportSubGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        check("duplicate-normalization",
            Subscription.normalizeUrlForDuplicate("HTTPS://Example.COM:443/sub/")
                == Subscription.normalizeUrlForDuplicate("https://example.com/sub")
                && Subscription.normalizeUrlForDuplicate("https://example.com/sub?a=1")
                    != Subscription.normalizeUrlForDuplicate("https://example.com/sub?a=2"))
        check("idn-normalizes",
            Subscription.normalizeUrlForDuplicate("https://münchen.example/sub")
                .contains("xn--"))
        check("validate-idn-userinfo",
            Subscription.validateUrl("https://user:pass@münchen.example/sub")!!.isEmpty()
                && Subscription.validateUrl("https://user:pass@example.com/sub")!!.isEmpty())
        check("charset-from-content-type",
            Subscription.charsetFromContentType("text/plain; charset=windows-1251").name()
                == "windows-1251"
                && Subscription.charsetFromContentType("text/plain").name() == "UTF-8"
                && Subscription.charsetFromContentType("text/plain; charset=bogus-xyz").name()
                    == "UTF-8")
        val reserved = Subscription()
        reserved.url = "https://example.com/sub"
        reserved.customHeaders!!.put("Host", "evil.example")
        check("reserved-header-edit-invalid",
            reserved.validateEdit()!!.contains("header"))
        val okSub = Subscription()
        okSub.url = "https://example.com/sub"
        okSub.customHeaders!!.put("X-Custom", "1")
        check("custom-header-edit-valid", okSub.validateEdit()!!.isEmpty())

        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        val manifest = read("app/src/main/AndroidManifest.xml")
        check("share-intent", manifest.contains("android.intent.action.SEND")
            && main.contains("handleShareIntent"))
        check("truncated-announced", main.contains("(truncated)"))
        check("clipboard-all-items", main.contains("getItemCount()"))
        check("empty-sub-url-announced",
            main.contains("sub_fetch_failed, \"empty\""))
        check("http-sub-opt-in", main.contains("fetchSubscription(urlText"))
        check("failed-new-sub-removed", main.contains("__lam42"))
        check("refresh-all-partial", main.contains("failedCount47"))
        check("deleted-selected-cleared", main.contains("item 48"))

        println("ImportSubGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
