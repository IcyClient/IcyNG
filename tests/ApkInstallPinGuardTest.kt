package com.ali.icyng
import java.io.File
// Item 11: update is notify-only; no in-app APK install path.
object ApkInstallPinGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val s = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
        check(s.contains("fun openUpdateReleasePage"))
        check(!s.contains("fun apkInstallIntent"))
        check(!s.contains("downloadAndInstallUpdate"))
        check(!s.contains("canRequestPackageInstalls"))
        val m = File("app/src/main/AndroidManifest.xml").readText()
        check(!m.contains("android.permission.REQUEST_INSTALL_PACKAGES\""))
    }
}
