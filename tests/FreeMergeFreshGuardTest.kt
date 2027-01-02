import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/FreeConfigFetcher.kt").readText()
    check(src.contains("fresh"))
    check(src.contains("freshIds7"))
    println("FreeMergeFreshGuardTest OK")
}
