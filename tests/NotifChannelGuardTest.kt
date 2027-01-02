import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
    check(src.contains("NotificationChannel"))
    println("NotifChannelGuardTest OK")
}
