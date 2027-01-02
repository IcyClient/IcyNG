package com.ali.icyng
object PendingVerifyGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        // Item 11 notify-only: no pending-APK verify/install path.
        val src = java.io.File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
        check(!src.contains("batch8-conc8"))
        check(!src.contains("launchPendingInstall"))
        check(src.contains("openUpdateReleasePage"))
    }
}
