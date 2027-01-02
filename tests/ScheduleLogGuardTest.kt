import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt").readText()
    check(src.contains("batch8-priv11:"))
    check(src.contains("schedule failed"))
    println("ScheduleLogGuardTest OK")
}
