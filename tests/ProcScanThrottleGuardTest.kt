import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/AetherEngine.kt").readText()
    check(src.contains("batch8-perf5:"))
    check(src.contains("30000L"))
    println("ProcScanThrottleGuardTest OK")
}
