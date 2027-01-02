import java.io.File
fun main() {
    val src = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
    // QA vc33000 fix1 + independent APK review: the whole
    // backup preview is removed — code and all four
    // backup_preview* strings in every language. The confirm
    // sheet shows only the generic note + envelope meta.
    check(!src.contains("backupPreview"))
    check(!src.contains("backup_preview"))
    check(src.contains("backupEnvelopeMeta"))
    check(src.contains("R.string.backup_note"))
    val res = File("app/src/main/res")
    val dirs = res.listFiles()!!.filter {
        it.isDirectory && it.name.startsWith("values")
    }
    check(dirs.size == 5)
    for (d in dirs) {
        val s = File(d, "strings.xml").readText()
        check(!s.contains("backup_preview"))
    }
    println("BackupSensitive2GuardTest OK")
}
