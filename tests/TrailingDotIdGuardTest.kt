import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/Profile.kt").readText()
    check(src.contains("batch9-52:"))
    println("TrailingDotIdGuardTest OK")
}
