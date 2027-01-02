import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/Store.kt").readText()
    check(src.contains("CACHE_LOCK"))
    println("StoreOpenLockGuardTest OK")
}
