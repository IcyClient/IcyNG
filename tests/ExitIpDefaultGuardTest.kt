import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
    check(src.contains("exitIpAuto"))
    check(src.contains("\"exitIpAuto\", false"))
    println("ExitIpDefaultGuardTest OK")
}
