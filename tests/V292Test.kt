package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** v2.92: full Java->Kotlin conversion guards + late UI directives. */
object V292Test {
    private var passed = 0
    private var failed = 0

    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }

    private fun read(path: String): String =
        String(Files.readAllBytes(Paths.get(path)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        // No Java sources remain in app or tests.
        var javaCount = 0
        var kotlinCount = 0
        for (root in listOf("app/src/main/java", "tests")) {
            Files.walk(Paths.get(root)).use { stream ->
                stream.forEach { p ->
                    val n = p.fileName.toString()
                    if (n.endsWith(".java")) javaCount++
                    if (n.endsWith(".kt")) kotlinCount++
                }
            }
        }
        check("kotlin-no-java-sources", javaCount == 0)
        check("kotlin-sources-present", kotlinCount >= 139)

        val gradle = read("app/build.gradle")
        check("version-29200", gradle.contains("versionCode 33000")
            && gradle.contains("versionName '3.04'"))
        check("kotlin-gradle-plugin", gradle.contains("org.jetbrains.kotlin.android")
            && gradle.contains("kotlin-stdlib"))

        // Two yellow triangles bottom-right of connect button removed.
        val orbit = read("app/src/main/java/com/ali/icyng/OrbitView.kt")
        check("connect-yellow-triangles-removed",
            !orbit.contains("traffic direction arrows")
                && !orbit.contains("drawPath"))

        // Widget: config name + flag removed, small size removed.
        val widget = read("app/src/main/java/com/ali/icyng/IcyWidgetProvider.kt")
        val manifest = read("app/src/main/AndroidManifest.xml")
        check("widget-no-config-name-flag",
            !widget.contains("widget_config")
                && !widget.contains("configName"))
        check("widget-small-removed",
            !manifest.contains("IcyWidgetProvider\$Small")
                && !Files.exists(Paths.get("app/src/main/res/layout/widget_icyng_small.xml"))
                && !Files.exists(Paths.get("app/src/main/res/xml/widget_icyng_small_info.xml")))

        // Status traffic icons: four supplied states, white.
        var whiteOk = true
        var frames = 0
        for (dir in listOf("idle", "up", "down", "updown")) {
            val xml = read("app/src/main/res/drawable/ic_stat_icyng_$dir.xml")
            frames++
            val colors = Regex("#[0-9A-Fa-f]{6,8}").findAll(xml)
                .map { it.value.uppercase() }.toSet()
            if (!colors.all { it == "#FFFFFFFF" || it == "#FFFFFF" }) whiteOk = false
        }
        check("status-icons-white", whiteOk && frames == 4)

        println("V292 $passed PASS $failed FAIL")
        if (failed > 0) System.exit(1)
    }
}
