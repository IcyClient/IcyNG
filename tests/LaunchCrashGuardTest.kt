package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: vc32400 crashed instantly on Ali's phone. Proven
 *  from the APK (DIAG-LAUNCH-CRASH-VC32400-2026-12-31): the
 *  manifest declares android:name=".IcyApp" and the source has
 *  class IcyApp : Application(), but the packaged classes.dex
 *  contained zero IcyApp. proguard-rules.pro kept Activity /
 *  Service / BroadcastReceiver / ContentProvider subclasses
 *  but had no keep for android.app.Application subclasses, so
 *  R8 (manual build, which never reads the manifest) shrank /
 *  renamed the Application class away and Android threw
 *  ClassNotFoundException before any activity or recovery
 *  screen could run. The JVM suite checked manifest/source
 *  text only, so it stayed green. These checks pin the keep
 *  rule, the packaged-APK manifest-component dex gate, the
 *  all-dex packaging, and the current project link. */
object LaunchCrashGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val manifest = read("app/src/main/AndroidManifest.xml")
        val app = read(
            "app/src/main/java/com/ali/icyng/IcyApp.kt")
        val rules = read("app/proguard-rules.pro")
        val manual = read("build-manual.sh")
        val checkApk = read("tools/check-apk.py")
        val updater = read(
            "app/src/main/java/com/ali/icyng/Updater.kt")
        val feedback = read(
            "app/src/main/java/com/ali/icyng/Feedback.kt")
        val main = read(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")

        check("manifest-declares-icyapp",
            manifest.contains("android:name=\".IcyApp\"")
                && app.contains("class IcyApp : Application()"))
        check("r8-keeps-application-subclasses",
            rules.contains(
                "-keep public class * extends " +
                    "android.app.Application { <init>(); }"))
        check("r8-keeps-icyapp-by-name",
            rules.contains(
                "-keep class com.ali.icyng.IcyApp { <init>(); }"))
        check("r8-keeps-all-manifest-component-kinds",
            rules.contains("extends android.app.Activity")
                && rules.contains("extends android.app.Service")
                && rules.contains(
                    "extends android.content.BroadcastReceiver")
                && rules.contains(
                    "extends android.content.ContentProvider"))
        check("r8-keeps-reflection-names",
            rules.contains("-keep class com.ali.icyng.Store {")
                && rules.contains(
                    "-keep class " +
                        "com.ali.icyng.UpdateAlarmReceiver"))
        check("apk-gate-manifest-components-in-dex",
            checkApk.contains("MANIFEST_COMPONENTS")
                && checkApk.contains(
                    "\"Lcom/ali/icyng/IcyApp;\"")
                && checkApk.contains(
                    "MANIFEST-COMPONENT-MISSING-IN-DEX"))
        check("apk-gate-covers-nested-components",
            checkApk.contains(
                "\"Lcom/ali/icyng/SubscriptionFetcher" +
                        "\$SubAlarmReceiver;\"")
                && checkApk.contains(
                    "\"Lcom/ali/icyng/FreeConfigFetcher" +
                        "\$FreeAlarmReceiver;\"")
                && checkApk.contains(
                    "\"Lcom/ali/icyng/InstallLinkActivity;\"")
                && checkApk.contains(
                    "\"Lcom/ali/icyng/TaskerPluginConfigActivity;\"")
                && checkApk.contains(
                    "\"Lcom/ali/icyng/TaskerPluginReceiver;\"")
                && checkApk.contains(
                    "\"Lcom/ali/icyng/ShareProvider;\"")
                && !checkApk.contains("IcyWidgetProvider\$Large"))
        check("manual-build-packages-all-dex",
            manual.contains("ls classes*.dex")
                && manual.contains("zip -9 -q -X \"\$OUT/unsigned.apk\" \$DEX_FILES")
                && manual.contains("R8 emitted no dex")
                && !manual.contains("unsigned.apk\" classes.dex"))
        check("project-link-icyclient",
            updater.contains(
                "const val DEFAULT_REPO: String = " +
                    "\"IcyClient/IcyNG\"")
                && feedback.contains(
                    "\"https://github.com/\" + Updater.DEFAULT_REPO")
                && main.contains(
                    "https://github.com/IcyClient/IcyNG"))
        val oldOwner = "fitt" + "xni"
        check("project-link-old-owner-gone",
            !updater.contains(oldOwner)
                && !feedback.contains(oldOwner)
                && !main.contains(oldOwner))

        println("LaunchCrashGuardTest $passed passed, $failed failed")
        if (failed > 0) throw AssertionError("LaunchCrashGuardTest")
    }
}
