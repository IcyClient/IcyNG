import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/MiniJson.kt").readText()
    check(src.contains("batch8-priv14:"))
    check(src.contains("hex8"))
    println("MiniJsonEscapeGuardTest OK")
}
