import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
    check(src.contains("setContentDescription"))
    println("ServerCardTalkGuardTest OK")
}
