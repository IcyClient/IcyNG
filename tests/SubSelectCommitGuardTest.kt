import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt").readText()
    check(src.contains("selectedId"))
    println("SubSelectCommitGuardTest OK")
}
