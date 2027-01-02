import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
    check(src.contains("ciGet(cfg,"))
    check(src.contains("ciGet(cfg, \"outbounds\")"))
    println("CustomCaseGuardTest OK")
}
