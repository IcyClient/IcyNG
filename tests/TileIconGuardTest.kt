import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/IcyTileService.kt").readText()
    check(src.contains("next-7:"))
    println("TileIconGuardTest OK")
}
