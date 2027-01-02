import java.io.File
fun main() {
    val info = File(
        "app/src/main/res/xml/widget_icyng_info.xml")
        .readText()
    val provider = File(
        "app/src/main/java/com/ali/icyng/" +
            "IcyWidgetProvider.kt").readText()
    val manifest = File(
        "app/src/main/AndroidManifest.xml").readText()
    // One resizable widget, one picker entry (item 26).
    check(info.contains(
        "android:resizeMode=\"horizontal|vertical\""))
    check(info.contains("android:minResizeWidth=\"40dp\"") &&
        info.contains("android:minResizeHeight=\"40dp\"") &&
        info.contains("android:maxResizeWidth=\"640dp\"") &&
        info.contains("android:maxResizeHeight=\"640dp\""))
    check(manifest.split("@xml/widget_icyng_info")
        .size - 1 == 1)
    // API 31+ exact resize; API <31 size-bucket layouts.
    check(provider.contains("Build.VERSION.SDK_INT >= 31") &&
        provider.contains("setViewLayoutWidth") &&
        provider.contains("pre31WidgetLayoutRes"))
    for (name in listOf("widget_icyng_xs", "widget_icyng_s",
            "widget_icyng_l", "widget_icyng_xl",
            "widget_icyng_xxl")) {
        check(provider.contains("R.layout.$name")) {
            "pre-31 bucket not wired: $name" }
        check(File("app/src/main/res/layout/$name.xml")
            .isFile) { "pre-31 bucket missing: $name" }
    }
    println("WidgetResizeGuardTest OK")
}
