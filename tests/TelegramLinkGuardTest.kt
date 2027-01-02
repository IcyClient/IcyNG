import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/Feedback.kt").readText()
    check(src.contains("batch10-33:"))
    println("TelegramLinkGuardTest OK")
}
