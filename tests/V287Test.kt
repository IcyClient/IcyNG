package com.ali.icyng

open class V287Test {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(n: String?, c: Boolean) {
            if (c) {
                passed++
                (System.out)!!.println(("PASS " + n))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + n))
            }
        }
        @JvmStatic fun main(a: Array<String?>?) {
            var none: String? = Feedback.buildReport("t", "body", "", "", "", "", "log", false)
            check("fb-no-device-fields", (((!((none)!!.contains("Version:")) && !((none)!!.contains("Android:"))) && !((none)!!.contains("ABI:"))) && !((none)!!.contains("Status:"))))
            var some: String? = Feedback.buildReport("t", "body", "2.87", "", "arm64-v8a", "", "", false)
            check("fb-selected-only", ((((some)!!.contains("Version: 2.87") && (some)!!.contains("ABI: arm64-v8a")) && !((some)!!.contains("Android:"))) && !((some)!!.contains("Status:"))))
            var main: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/java/com/ali/icyng/MainActivity.kt")))!!, charset("UTF-8"))
            check("fb-switches-default-off", ((((main)!!.contains("(incVersion)!!.setChecked(false)") && (main)!!.contains("(incAndroid)!!.setChecked(false)")) && (main)!!.contains("(incAbi)!!.setChecked(false)")) && (main)!!.contains("(incStatus)!!.setChecked(false)")))
            var gradle: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/build.gradle")))!!, charset("UTF-8"))
            check("version-28700", (gradle)!!.contains("versionCode 33000"))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
