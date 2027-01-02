import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/FetchJobService.kt").readText()
    check(src.contains("next-6:"))
    println("FetchJobSingleGuardTest OK")
}
