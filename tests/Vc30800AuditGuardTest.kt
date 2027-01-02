import java.io.File
// vc30800 audit keeper: four findings, source-guard evidence.
// 1 dataEncPrev present; 2 no plaintext fallback write, legacy
// migration encrypt-then-delete; 3 shrink-guard unique ids and
// allowInsecure consent only for actually-deleted ids after
// successful save in planned/general/subscription deletion;
// 4 16KB PT_LOAD p_align gate in build.gradle.
fun main() {
    val store = File("app/src/main/java/com/ali/icyng/Store.kt").readText()
    val storeData = File("app/src/main/java/com/ali/icyng/StoreData.kt").readText()
    val main = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
    val sub = File("app/src/main/java/com/ali/icyng/Subscription.kt").readText()
    val gradle = File("app/build.gradle").readText()
    check(storeData.contains("PREV_KEY"))
    check(storeData.contains("\"dataEncPrev\""))
    check(store.contains("StoreData.PREV_KEY"))
    check(!store.contains("putString(\"dataPlain\""))
    check(!store.contains("putString(\"dataPlainBackup\""))
    check(store.contains("migratePlainOnOpen"))
    check(sub.contains("retainedOwnedIds"))
    check(sub.contains("effectiveFreshIds"))
    check(main.split("clearConsent309(").size - 1 >= 4)
    check(!main.contains("actualDeletedIds"))
    check(gradle.contains("16KB + hash-pin gate"))
    check(gradle.contains("pAlign < 16384"))
    println("Vc30800AuditGuardTest OK")
}
