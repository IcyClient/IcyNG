import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/Health.kt").readText()
    check(src.contains("batch8-perf17:"))
    println("StatsSplitGuardTest OK")
}
