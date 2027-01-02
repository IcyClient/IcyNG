import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
    // happyEyeballs prioritizeIPv6 is emitted from hePrioritizeIPv6.
    check(src.contains("hePrioritizeIPv6"))
    check(src.contains("prioritizeIPv6" + '\\' + '"' + ":"))
    println("PrioritizeIpv6GuardTest OK")
}
