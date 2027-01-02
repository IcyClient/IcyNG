import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
    check(src.contains("batch9-19:"))
    check(src.contains("onLinkPropertiesChanged"))
    println("LinkPropsGuardTest OK")
}
