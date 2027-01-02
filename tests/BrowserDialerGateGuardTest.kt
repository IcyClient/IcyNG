import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
    // Gate stays outside the native try (ref22-6).
    check(src.contains("ref22-6:"))
    // vc32800 wired behavior: WebView/OkHttp on ws/xhttp only,
    // explicit NR codes, member dialer requests fail closed.
    check(src.contains("NR:browser-dialer-unsupported"))
    check(src.contains("NR:browser-dialer-transport-unsupported"))
    check(src.contains("NR:browser-dialer-port-unavailable"))
    check(src.contains("bdWanted"))
    check(src.contains("chainMembers"))
    val profile = File("app/src/main/java/com/ali/icyng/Profile.kt").readText()
    check(profile.contains("unsupported:browser-dialer-transport"))
    check(profile.contains("unsupported:browser-dialer\""))
    println("BrowserDialerGateGuardTest OK")
}
