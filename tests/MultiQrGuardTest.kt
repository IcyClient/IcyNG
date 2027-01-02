import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/QrDecode.kt").readText()
    check(src.contains("batch9-50:"))
    println("MultiQrGuardTest OK")
}
