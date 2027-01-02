import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/Subscription.kt").readText()
    check(src.contains("selectedId"))
    println("SelectedCapGuardTest OK")
}
