import java.io.File
fun main() {
    for (name in listOf("widget_icyng_xs", "widget_icyng_s",
        "widget_icyng", "widget_icyng_l",
        "widget_icyng_xl", "widget_icyng_xxl")) {
        val src = File(
            "app/src/main/res/layout/$name.xml").readText()
        check(src.contains("v303-19") &&
            src.contains("android:maxLines=\"1\"") &&
            src.contains("android:ellipsize=\"end\"")) {
            "widget ellipsize missing in $name" }
    }
    println("WidgetEllipsizeGuardTest OK")
}
