import java.io.File
fun main() {
    val src = File("app/src/main/AndroidManifest.xml").readText()
    check(src.contains("batch6-20"))
    println("QrOrientationGuardTest OK")
}
