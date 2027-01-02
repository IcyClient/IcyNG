import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
    // burstObservatory only for leastLoad, observatory only for
    // leastPing; emitted observatory carries no "type" field
    // (behavior covered by XrayWiringTest).
    check(src.contains("burstObservatory"))
    check(src.contains("enableConcurrency"))
    check(!src.contains("enableConcurrency" + '\\' + '"' + ":true," + '\\' + '"' + "type"))
    println("ObservatoryTypeGuardTest OK")
}
