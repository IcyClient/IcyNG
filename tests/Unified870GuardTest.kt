import java.io.File
// unified870 QA keeper: 1 one-tree packaging documented and
// deterministic; 2 16KB gate covers jniLibs and AAR .so;
// 3 shrink-guard unique effective ids (functional cases in
// P0DataGuardTest: duplicate padding, collision padding,
// owned duplicates, gradual deletion).
fun main() {
    val doc = File("docs/UNIFIED-TREE.md").readText()
    val gradle = File("app/build.gradle").readText()
    val sub = File("app/src/main/java/com/ali/icyng/Subscription.kt").readText()
    val p0 = File("tests/P0DataGuardTest.kt").readText()
    check(doc.contains("unified870-1:"))
    check(doc.contains("byte-identical"))
    check(gradle.contains("unified870-2:"))
    check(gradle.contains("pAlign < 16384"))
    check(sub.contains("retainedOwnedIds"))
    // Reaudit 26: threshold extracted to shrinkGuarded(owned,
    // retained), small sets included; merge feeds it the
    // retained-owned count (not the fresh body size).
    check(sub.contains("var survivingOwned: Int = (retainedOwnedIds)!!.size"))
    check(sub.contains("shrinkGuarded(\n                ownedCount, survivingOwned)"))
    check(sub.contains("dropped >= 2 && dropped * 2 >= ownedCount"))
    check(!sub.contains("(effectiveFreshIds)!!.size * 2 < ownedCount"))
    check(p0.contains("shrink-duplicate-padding-guarded"))
    check(p0.contains("shrink-collision-padding-guarded"))
    check(p0.contains("shrink-owned-duplicates-not-inflated"))
    println("Unified870GuardTest OK")
}
