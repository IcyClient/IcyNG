package com.ali.icyng

import java.io.File
import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: vc32200 APK build stopped at AAPT2 on an unescaped
 *  apostrophe in values-it/strings.xml (un'altra), and fetch-cores.sh
 *  looked for a psiphon binary that the pinned Aether tarball ships
 *  as pt/psiphon-tunnel-core. No locale may carry an unescaped
 *  apostrophe or double quote in an unquoted string, every locale
 *  keeps the full key set, and the fetch name stays corrected. */
object Aapt2StringsGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val res = File("app/src/main/res")
        val locales = res.listFiles()
            ?.filter { it.isDirectory && it.name.startsWith("values") }
            ?.sortedBy { it.name } ?: emptyList()
        check("aapt2-locales-5", locales.size == 5)

        val stringRe = Regex("""<(string|item)\b[^>]*>(.*)</\1>""")
        val tagRe = Regex("""</?[a-zA-Z][^>]*>""")
        var totalKeys = 0
        var bad = 0
        var perLocaleOk = true
        for (dir in locales) {
            val f = File(dir, "strings.xml")
            if (!f.isFile) { perLocaleOk = false; continue }
            var keys = 0
            for (line in read(f.path).lines()) {
                val m = stringRe.find(line) ?: continue
                keys++
                val inner = tagRe.replace(m.groupValues[2], "")
                if (inner.length >= 2 && inner.startsWith("\"")
                    && inner.endsWith("\"")) continue
                for (j in inner.indices) {
                    val ch = inner[j]
                    if ((ch == '\'' || ch == '"')
                        && (j == 0 || inner[j - 1] != '\\')) {
                        bad++
                        println("BAD ${dir.name}/strings.xml: $line")
                        break
                    }
                }
            }
            if (keys != 1006) perLocaleOk = false
            totalKeys += keys
        }
        check("aapt2-no-unescaped-apostrophe-or-quote", bad == 0)
        check("aapt2-strings-5x1006", perLocaleOk && totalKeys == 5 * 1006)


        val fetch = read("fetch-cores.sh")
        check("fetch-psiphon-tunnel-core-name",
            fetch.contains("psiphon:pt/psiphon-tunnel-core")
                && !fetch.contains("for name in aether psiphon"))

        println("Aapt2StringsGuardTest $passed passed, $failed failed")
        if (failed > 0) throw AssertionError("Aapt2StringsGuardTest")
    }
}
