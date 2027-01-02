import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
    check(src.contains("setMinimumHeight(dp(48))"))
    check(!src.contains("setMinHeight(dp(38))"))
    println("TouchTargetGuardTest OK")
}
