import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
    val start = src.indexOf("fun checkExitIp()")
    check(start >= 0)
    val end = src.indexOf("fun chainPicker()", start)
    check(end > start)
    val body = src.substring(start, end)
    check(body.contains("customInfoUrl"))
    check(body.contains("if (!(customInfoUrl))"))
    check(body.contains("ExitInfo.mergeSameIp(info, second)"))
    check(!body.contains("info = second"))
    check(body.contains("ExitInfo.resolveInfoUrl("))
    check(body.contains("getStr(\"connInfoUrl\", \"\"), true)"))
    val exitInfo = File("app/src/main/java/com/ali/icyng/ExitInfo.kt").readText()
    check(exitInfo.contains("startsWith(\"https://\")"))
    check(exitInfo.contains("return if (consented) DEFAULT_INFO_URL else \"\""))
    println("ExitManualGuardTest OK")
}
