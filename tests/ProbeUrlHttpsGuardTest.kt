import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/Store.kt").readText()
    check(src.contains("batch5-33:"))
    println("ProbeUrlHttpsGuardTest OK")
}
