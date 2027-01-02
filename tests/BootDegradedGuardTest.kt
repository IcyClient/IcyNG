import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/BootReceiver.kt").readText()
    check(src.contains("next-5:"))
    println("BootDegradedGuardTest OK")
}
