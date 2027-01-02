package com.ali.icyng
import java.io.File
// Items 11/12: notify-only update + PattNG SDK/permissions parity.
object Items1112GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val g = File("app/build.gradle").readText()
        check(g.contains("release(37)")) // compileSdk 37.1
        check(g.contains("it.minorApiLevel = 1"))
        check(g.contains("minSdk 29"))
        check(g.contains("targetSdk 37"))
        check(g.contains("versionCode 33100"))
        check(g.contains("versionName '3.05'"))
        check(!g.contains("'libtor.so'") && !g.contains("'liblyrebird.so'"))
        val root = File("build.gradle").readText()
        check(root.contains("9.5.3")) // AGP, PattNG parity
        check(root.contains("2.5.0")) // Kotlin, PattNG parity
        val m = File("app/src/main/AndroidManifest.xml").readText()
        check(m.contains("android.permission.CHANGE_NETWORK_STATE\""))
        check(!m.contains("com.ali.icyng.permission.WIDGET"))
        check(!m.contains("com.ali.icyng.permission.BOOT"))
        check(!m.contains("<permission "))
        for (p in listOf("INTERNET", "ACCESS_NETWORK_STATE",
            "CHANGE_NETWORK_STATE",
            "ACCESS_LOCAL_NETWORK", "CAMERA",
            "FOREGROUND_SERVICE", "FOREGROUND_SERVICE_SPECIAL_USE",
            "POST_NOTIFICATIONS", "RECEIVE_BOOT_COMPLETED",
            "QUERY_ALL_PACKAGES",
            )) {
            check(m.contains("android.permission.$p\"")) { p }
        }
        check(!m.contains("android.permission.REQUEST_INSTALL_PACKAGES\""))
        check(m.contains("android.net.VpnService.SUPPORTS_ALWAYS_ON"))
        val s = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
        check(s.contains("openUpdateReleasePage(rel)")) // vc32900 integrated call site
        check(s.contains("Intent.ACTION_VIEW"))
        check(!s.contains("downloadAndInstallUpdate"))
    }
}
