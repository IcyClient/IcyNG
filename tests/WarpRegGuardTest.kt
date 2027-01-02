import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/AetherEngine.kt").readText()
    check(src.contains("batch8-conc4:"))
    println("WarpRegGuardTest OK")
}
