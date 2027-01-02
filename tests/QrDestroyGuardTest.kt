import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/QrScanActivity.kt").readText()
    check(src.contains("onDestroy"))
    println("QrDestroyGuardTest OK")
}
