import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
    check(src.contains("multicast/mDNS routed via TUN"))
    check(!src.contains("excludeRoute")) // no mDNS bypass
    println("MdnsBypassGuardTest OK")
}
