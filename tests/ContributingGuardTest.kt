import java.io.File
fun main() {
    val src = File("docs/CONTRIBUTING.md").readText()
    check(src.contains("batch6-28"))
    println("ContributingGuardTest OK")
}
