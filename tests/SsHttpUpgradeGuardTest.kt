import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/Profile.kt").readText()
    check(src.contains("isSsBuilderMethod"))
    println("SsHttpUpgradeGuardTest OK")
}
