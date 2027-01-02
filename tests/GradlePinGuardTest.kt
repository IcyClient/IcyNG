import java.io.File
fun main() {
    val src = File("gradle/wrapper/gradle-wrapper.properties").readText()
    check(src.contains("gradle-9.9.4") && src.contains("distributionSha256Sum=b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b")) // vc32900: Ali android pin
    println("GradlePinGuardTest OK")
}
