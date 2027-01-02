import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/AetherEditor.kt").readText()
    check(src.contains("unknown"))
    println("EditorUnknownGuardTest OK")
}
