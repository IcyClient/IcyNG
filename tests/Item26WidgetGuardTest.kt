package com.ali.icyng

import java.io.File

/** Item 26 keeper: no status-icon halo, API <31 icon
 *  sizing, one resizable widget for every size,
 *  Vazirmatn status text. Source/layout evidence only;
 *  no phone evidence is claimed here. */
object Item26WidgetGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        File(p).readText(Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val provider = read(
            "app/src/main/java/com/ali/icyng/" +
                "IcyWidgetProvider.kt")
        val receiver = read(
            "app/src/main/java/com/ali/icyng/" +
                "IcyWidgetActionReceiver.kt")
        val info = read(
            "app/src/main/res/xml/widget_icyng_info.xml")
        val manifest = read(
            "app/src/main/AndroidManifest.xml")
        val buckets = listOf(
            "widget_icyng_xs" to "28dp",
            "widget_icyng_s" to "48dp",
            "widget_icyng" to "64dp",
            "widget_icyng_l" to "96dp",
            "widget_icyng_xl" to "144dp",
            "widget_icyng_xxl" to "192dp")
        // No halo: provider draws a thin state ring and
        // never selects the thick-ring button/power
        // resources; layouts start from the launcher icon.
        check("no-halo-resources",
            !provider.contains("widget_button_on") &&
                !provider.contains("widget_button_off") &&
                !provider.contains("widget_power_amber") &&
                !provider.contains("widget_power_red") &&
                provider.contains("widgetStatusIconBitmap") &&
                provider.contains("setImageViewBitmap") &&
                provider.contains("size * 0.03f"))
        check("state-colors",
            provider.contains("0xFF22C55E") &&
                provider.contains("0xFFF59E0B") &&
                provider.contains("0xFFEF4444") &&
                provider.contains("0xFF94A3B8"))
        for ((name, iconDp) in buckets) {
            val lay = read(
                "app/src/main/res/layout/$name.xml")
            check("bucket-$name",
                lay.contains("widget_conn_icon") &&
                    lay.contains(
                        "android:layout_width=\"$iconDp\"") &&
                    lay.contains("widget_app_icon") &&
                    lay.contains("widget_status") &&
                    !lay.contains("widget_button_off") &&
                    !lay.contains("widget_power_"))
            check("vazirmatn-$name",
                lay.contains(
                    "android:fontFamily=" +
                        "\"@font/vazirmatn_bold\""))
        }
        // API <31 sizing is wired; API 31+ stays exact.
        check("pre31-buckets-wired",
            provider.contains("pre31WidgetLayoutRes") &&
                provider.contains(
                    "R.layout.widget_icyng_xs") &&
                provider.contains(
                    "R.layout.widget_icyng_xxl") &&
                provider.contains("setViewLayoutWidth") &&
                provider.contains("setViewLayoutHeight"))
        // Exactly one resizable widget/picker entry.
        check("one-resizable-widget",
            info.contains(
                "android:resizeMode=" +
                    "\"horizontal|vertical\"") &&
                manifest.split("@xml/widget_icyng_info")
                    .size - 1 == 1 &&
                provider.contains(
                    "arrayOf(IcyWidgetProvider::class.java)"))
        check("toggle-receiver-only",
            receiver.contains("toggleEnabled") &&
                receiver.contains("return true"))
        println("RESULT Item26WidgetGuardTest " +
            "passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
