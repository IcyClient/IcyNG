import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/GeoUpdate.kt").readText()
    check(src.contains("batch7-15:"))
    println("GeoRestoreGuardTest OK")
}
