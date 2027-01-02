package com.ali.icyng
import java.io.File
// vc31700-fix2 + vc31800: shrink-guard measures retained owned
// identity overlap (own id or override twin, per profile);
// new-id padding cannot bypass it. Reaudit 26: the threshold
// moved into Subscription.shrinkGuarded(owned, retained) and
// now covers small sets too (losing 2+ and at least half),
// while 1->1 rotation and losing 1 of 2 stay allowed.
object ShrinkRetainedGuardTest {
 @JvmStatic fun main(a:Array<String?>?){
  var f=0; fun check(n:String,c:Boolean){println((if(c)"PASS " else "FAIL ")+n); if(!c)f++}
  val s=File("app/src/main/java/com/ali/icyng/Subscription.kt").readText()
  check("retained-owned",s.contains("retainedOwnedIds")&&s.contains("(ownedIds)!!.contains(fid317)"))
  // Guard is computed on the retained count, via the pure
  // helper, and keepMissing follows it.
  check("guard-on-retained",s.contains("var survivingOwned: Int = (retainedOwnedIds)!!.size")
      &&s.contains("shrinkGuarded(\n                ownedCount, survivingOwned)")
      &&s.contains("if (shrinkGuarded304) {\n                keepMissing = true"))
  check("not-size-only",!s.contains("(effectiveFreshIds)!!.size * 2 < ownedCount"))
  check("twin-per-profile",s.contains("ownedTwinIds")
      &&s.contains("(ownedTwinIds)!!.get(oid)")
      &&s.contains("(effectiveFreshIds)!!.contains(twin314)")
      &&s.contains("dropped >= 2 && dropped * 2 >= ownedCount"))
  // Functional threshold (reaudit 26 small sets).
  check("shrink-small-set-guarded",Subscription.shrinkGuarded(3,1)&&Subscription.shrinkGuarded(2,0)&&Subscription.shrinkGuarded(4,2))
  check("shrink-single-loss-allowed",!Subscription.shrinkGuarded(1,0)&&!Subscription.shrinkGuarded(2,1)&&!Subscription.shrinkGuarded(3,2))
  check("shrink-large-set",Subscription.shrinkGuarded(8,4)&&!Subscription.shrinkGuarded(8,5)&&!Subscription.shrinkGuarded(0,0)&&!Subscription.shrinkGuarded(5,5))
  println("ShrinkRetainedGuardTest failed=$f"); if(f>0)kotlin.system.exitProcess(1)
 }
}
