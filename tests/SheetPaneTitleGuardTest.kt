package com.ali.icyng
import java.io.File
object SheetPaneTitleGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val s = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
        check(s.contains("batch10-13"))
        check(s.contains("setAccessibilityPaneTitle(title)"))
        check(s.contains("SDK_INT >= 28"))
    }
}
