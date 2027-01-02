import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
    check(src.contains("batch8-priv10:"))
    check(src.contains("postDelayed(refreshPreview, 300L)"))
    println("FeedbackDebounceGuardTest OK")
}
