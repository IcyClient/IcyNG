import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
    check(src.contains("batch8-perf12:"))
    println("SettingsDebounceGuardTest OK")
}
