import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/AetherEngine.kt").readText()
    check(src.contains("ref-fresh-3:"))
    println("MimScanModeGuardTest OK")
}
