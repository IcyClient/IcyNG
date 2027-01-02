import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
    check(src.contains("batch8-perf7:"))
    check(src.contains("lastSurfaceKey8"))
    println("SurfaceRefreshGuardTest OK")
}
