package com.ali.icyng
import java.io.File
// vc31700-fix keeper: single gateway class, actualDeletedIds defined
// at every clearAllowInsecureConsent(actualDeletedIds) site, and
// shrink-guard counts unique effective fresh ids (collisions out).
object Unified317FixGuardTest {
 @JvmStatic fun main(a:Array<String?>?){
  var f=0; fun check(n:String,c:Boolean){println((if(c)"PASS " else "FAIL ")+n); if(!c)f++}
  val gw=File("app/src/main/java/com/ali/icyng/EngineSocksGateway.kt").readText()
  check("single-gateway-class",gw.split("class EngineSocksGateway").size-1==1)
  check("gateway-udp",gw.contains("cmd != 1 && cmd != 3"))
  check("gateway-companion",gw.contains("fun constantTimeEquals")&&gw.contains("fun randomToken"))
  val m=File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
  // vc31800 stronger: undefined actualDeletedIds removed entirely;
  // consent cleared via clearConsent309 on actually-removed ids.
  check("actualDeletedIds-undefined-removed",!m.contains("actualDeletedIds"))
  check("consent-clear-sites",m.split("clearConsent309(").size-1>=4)
  val s=File("app/src/main/java/com/ali/icyng/Subscription.kt").readText()
  // Reaudit 26: threshold extracted to shrinkGuarded(owned,
  // retained) = dropped>=2 && dropped*2>=owned (small sets
  // included); merge feeds it the retained-owned count.
  check("shrink-effective-unique",s.contains("effectiveFreshIds")&&s.contains("ownedUniqueIds")&&s.contains("nonOwnedIds")
      &&s.contains("dropped >= 2 && dropped * 2 >= ownedCount")
      &&s.contains("var survivingOwned: Int = (retainedOwnedIds)!!.size")
      &&s.contains("shrinkGuarded(\n                ownedCount, survivingOwned)"))
  check("shrink-threshold-functional",Subscription.shrinkGuarded(3,1)&&!Subscription.shrinkGuarded(3,2)&&!Subscription.shrinkGuarded(2,1)&&Subscription.shrinkGuarded(8,4))
  println("Unified317FixGuardTest failed=$f"); if(f>0)kotlin.system.exitProcess(1)
 }
}
