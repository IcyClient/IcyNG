package com.ali.icyng
import java.io.File
object FieldErrorGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val s = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
        check(s.contains("batch10-6"))
        check(s.contains("setError(getString(R.string.manual_invalid))"))
        check(s.contains("requestFocus()"))
    }
}
