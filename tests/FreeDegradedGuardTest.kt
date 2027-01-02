import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/FreeConfigFetcher.kt").readText()
    check(src.contains("next-2b:"))
    println("FreeDegradedGuardTest OK")
}
