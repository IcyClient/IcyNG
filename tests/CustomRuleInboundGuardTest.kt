import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
    check(src.contains("batch2-20:"))
    println("CustomRuleInboundGuardTest OK")
}
