import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
    check(src.contains("five locales: fa/en/ar/tr/ru"))
    check(!src.contains("16 languages"))
    println("LanguageCountGuardTest OK")
}
