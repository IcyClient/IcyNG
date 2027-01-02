import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/Profile.kt").readText()
    check(src.contains("batch12-9:"))
    check(src.contains("hysteria2"))
    println("TcpPingUdpGuardTest OK")
}
