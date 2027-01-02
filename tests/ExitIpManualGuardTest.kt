import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
    check(src.contains("infoUrl"))
    check(src.contains("customInfoUrl"))
    check(src.contains("ExitInfo.mergeSameIp(info, second)"))
    check(src.contains("startsWith(\"https://\")"))
    println("ExitIpManualGuardTest OK")
}
