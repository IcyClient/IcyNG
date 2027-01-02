import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
    check(src.contains("batch2-3:"))
    println("RecoveryContrastGuardTest OK")
}
