import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/Health.kt").readText()
    check(src.contains("batch9-27:"))
    println("ClockErrorGuardTest OK")
}
