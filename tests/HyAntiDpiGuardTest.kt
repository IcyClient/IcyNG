import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
    check(src.contains("v303-35:"))
    println("HyAntiDpiGuardTest OK")
}
