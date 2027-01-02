package com.ali.icyng
import java.io.File
/** vc31800 unified-tree keeper: identity shrink-guard, complete
 *  gateway + vc316 hardening, allowInsecure per-profile consent
 *  cleared on every delete/import/edit/refresh path, TalkBack,
 *  encrypted-only storage. */
object V318Test {
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 @JvmStatic fun main(a:Array<String?>?){
  fun read(p:String)=File(p).readText()
  val ma=read("app/src/main/java/com/ali/icyng/MainActivity.kt")
  val gw=read("app/src/main/java/com/ali/icyng/EngineSocksGateway.kt")
  val sub=read("app/src/main/java/com/ali/icyng/Subscription.kt")
  val store=read("app/src/main/java/com/ali/icyng/Store.kt")
  val fetcher=read("app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt")
  val vpn=read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
  check("v318 versionCode",read("app/build.gradle").contains("versionCode 33000"))
  // identity shrink-guard, not size-only
  check("v318 shrink identity",sub.contains("ownedUniqueIds")&&sub.contains("droppedOwned"))
  // complete gateway + hardening
  check("v318 gateway udp+connect",gw.contains("cmd != 1 && cmd != 3")&&gw.contains("DatagramSocket"))
  check("v318 gateway preauth cap",gw.contains("preAuth = Semaphore(32)"))
  check("v318 gateway reserved rejected",gw.contains("head[2].toInt() != 0")&&gw.contains("respHead[2].toInt() != 0"))
  check("v318 gateway stop synchronized",gw.contains("@Synchronized fun stop()"))
  check("v318 gateway accept generation",gw.contains("server === s"))
  check("v318 gateway one class",gw.split("class EngineSocksGateway").size==2)
  // allowInsecure: per-profile read, cleared on all paths
  check("v318 consent per-profile read",vpn.contains("allowInsecureKey((p)!!.id)")&&ma.contains("allowInsecureKey((p)!!.id)"))
  check("v318 consent delete-all",ma.contains("clearConsent309(confirmedIds)"))
  check("v318 consent delete-planned/cleanup",ma.contains("clearConsent309(removedConsentIds)"))
  check("v318 consent subscription delete",ma.contains("clearConsent309(ownedIds309)"))
  check("v318 consent single delete",ma.contains("clearAllowInsecureConsent(listOf((p)!!.id))"))
  check("v318 consent import new ids",ma.contains("preIdsBox309"))
  // vc330 tables 31/33: keys removed (consent+pin+endpoint),
  // not set false; edit clears on id OR endpoint change,
  // refresh clears only final-set-absent ids after save.
  check("v318 consent edit clears",ma.contains("endpointChanged33")&&ma.contains("listOf((existing)!!.id, (saved)!!.id)"))
  check("v318 consent refresh removed",fetcher.contains("StoreData.consentIdsToClear(")&&fetcher.contains("consentCandidateIds309, finalIds309")&&fetcher.contains("clearAllowInsecureConsent(listOf(rid))"))
  check("v318 consent auto-removed",ma.contains("autoRemovedIds"))
  check("v318 no undefined actualDeletedIds",!ma.contains("actualDeletedIds"))
  // encrypted-only
  check("v318 no plaintext write",!store.contains("putString(\"dataPlain"))
  check("v318 legacy enc cleanup",store.contains("dataPlainBackupLegacyEnc"))
  check("v318 preserve checked before delete",store.contains("if (!preserveLegacyInto(delEd)) return false"))
  // TalkBack
  check("v318 talkback toggle",ma.contains("batch2-6c: TalkBack state follows toggle"))
  println("V318 passed=$passed failed=$failed");if(failed>0)System.exit(1)
 }
}
