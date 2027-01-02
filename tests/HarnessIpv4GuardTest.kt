import java.io.File
fun check(name: String, cond: Boolean) { if (!cond) throw AssertionError(name); println("PASS " + name) }
fun main() {
    val script = File("tests/run-tests.sh").readText()
    check("harness-ipv4-all-tests", script.split("-Djava.net.preferIPv4Stack=true").size - 1 >= 2)
    check("harness-ipv4-main-loop", script.lines().any { it.contains("\"\$CLS\"") && it.contains("-Djava.net.preferIPv4Stack=true") })
}
