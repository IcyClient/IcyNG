package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths
import java.util.HashMap
import java.util.regex.Matcher
import java.util.regex.Pattern

/** Language tests: locale resolution + fa/en string completeness. */
open class LanguageTest {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(name: String?, cond: Boolean) {
            if (cond) {
                passed++
                (System.out)!!.println(("PASS " + name))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + name))
            }
        }
        internal @JvmStatic fun parseStrings(path: String?): MutableMap<String?, String?>? {
            var xml: String? = String((Files.readAllBytes(Paths.`get`(path)))!!, charset("UTF-8"))
            var `out`: MutableMap<String?, String?>? = HashMap<String?, String?>()
            var m: Matcher? = (Pattern.compile("<string name=\"([^\"]+)\">(.*?)</string>", Pattern.DOTALL))!!.matcher(xml)
            __loop1@ while ((m)!!.find()) {
                (`out`)!!.put((m)!!.group(1), (m)!!.group(2))
            }
            return `out`
        }
        internal @JvmStatic fun specifiers(s: String?): String? {
            var m: Matcher? = (Pattern.compile("%\\d+\\\$[sd]"))!!.matcher(s)
            var sb: StringBuilder? = StringBuilder()
            __loop2@ while ((m)!!.find()) {
                ((sb)!!.append((m)!!.group()))!!.append(' ')
            }
            return (sb)!!.toString()
        }
        @JvmStatic fun main(args: Array<String?>?) {
            // System-default detection
            check("system fa -> fa", "fa".equals(L10n.resolve("system", "fa")))
            check("system fa-IR -> fa", "fa".equals(L10n.resolve("system", "fa-IR")))
            check("system en -> en", "en".equals(L10n.resolve("system", "en")))
            check("system en-US -> en", "en".equals(L10n.resolve("system", "en-US")))
            check("system de -> en", "en".equals(L10n.resolve("system", "de")))
            check("system ar -> ar", "ar".equals(L10n.resolve("system", "ar")))
            check("system null -> en", "en".equals(L10n.resolve("system", null)))
            // User override wins over phone language
            check("override fa on en phone", "fa".equals(L10n.resolve("fa", "en")))
            check("override en on fa phone", "en".equals(L10n.resolve("en", "fa")))
            check("unknown pref -> system", "fa".equals(L10n.resolve("xx", "fa")))
            check("null pref -> system fr en", "en".equals(L10n.resolve(null, "fr")))
            // String completeness fa == en, same format specifiers
            var en: MutableMap<String?, String?>? = parseStrings((args)!![0])
            var fa: MutableMap<String?, String?>? = parseStrings((args)!![1])
            check((("en strings present (" + (en)!!.size) + ")"), ((en)!!.size >= 80))
            check("fa keys == en keys", ((en)!!.keys)!!.equals((fa)!!.keys))
            var specsOk: Boolean = true
            var nonEmpty: Boolean = true
            __loop3@ for (k in ((en)!!.keys)!!) {
                if (!((specifiers((en)!!.`get`(k)))!!.equals(specifiers((fa)!!.getOrDefault(k, ""))))) {
                    specsOk = false
                    (System.out)!!.println(("  spec mismatch: " + k))
                }
                if (((((en)!!.`get`(k))!!.trim { it <= ' ' })!!.isEmpty() || (((fa)!!.getOrDefault(k, ""))!!.trim { it <= ' ' })!!.isEmpty())) {
                    nonEmpty = false
                }
            }
            check("format specifiers match fa/en", specsOk)
            check("no empty strings", nonEmpty)
            // widget + notification + language keys exist in both
            __loop4@ for (k in arrayOf("widget_name", "widget_desc", "widget_connect", "widget_disconnect", "notif_stop", "notif_restart", "lang_system", "lang_fa", "lang_en", "language_title")) {
                check(("key both: " + k), ((en)!!.containsKey(k) && (fa)!!.containsKey(k)))
            }
            (System.out)!!.println(((((((("RESULT passed=" + passed) + " failed=") + failed) + " enKeys=") + (en)!!.size) + " faKeys=") + (fa)!!.size))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
