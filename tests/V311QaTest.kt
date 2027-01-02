package com.ali.icyng
import java.io.File
object V311QaTest{
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 @JvmStatic fun main(a:Array<String?>?){
  val root=File(System.getProperty("user.dir"));fun read(p:String)=File(root,p).readText()
  val main=read("app/src/main/java/com/ali/icyng/MainActivity.kt")
  val store=read("app/src/main/java/com/ali/icyng/Store.kt")
  // Owner decision: no plaintext primary/backup writes at all.
  check("v311qa no dataPlain write",!store.contains("putString(\"dataPlain\""))
  check("v311qa no dataPlainBackup",!store.contains("putString(\"dataPlainBackup\""))
  check("v311qa encrypted prev kept",store.contains("dataEncPrev"))
  // Consent cleared for really-removed ids from fresh data,
  // not the stale UI snapshot vc31100 used for sub delete.
  check("v311qa consent fresh ids",main.contains("val ownedIds309 = removedConsentIds"))
  check("v311qa consent cleanup fresh",!main.contains("clearConsent309((targets)"))
  // Import preview counts distinct new ids.
  check("v311qa preview distinct new",main.contains("map { (it)!!.id }.toSet().count"))
  // Gallery size cap restored alongside bounds-first decode.
  val qr=read("app/src/main/java/com/ali/icyng/QrScanActivity.kt")
  check("v311qa gallery cap",qr.contains("openAssetFileDescriptor")&&qr.contains("image too large"))
  check("v311qa backup roundtrip",main.contains("backup envelope roundtrip failed"))
  // Restored/forged retry fields are clamped to the real
  // backoff range (vc31100 allowed +7 days, blocking updates).
  val now=System.currentTimeMillis()
  val sub=Subscription("https://example.com/sub")
  sub.lastAttemptAt=now+7L*86400000L
  sub.nextRetryAt=now+7L*86400000L
  sub.consecutiveFailures=99
  val d=StoreData.Data();(d.subscriptions)!!.add(sub)
  val back=StoreData.decode(StoreData.encode(d))!!.subscriptions!![0]!!
  check("v311qa nextRetry clamped 6h",back.nextRetryAt<=now+6L*3600000L+60000L)
  check("v311qa lastAttempt not future",back.lastAttemptAt<=now+60000L)
  check("v311qa failures clamped",back.consecutiveFailures<=32)
  // Legit backoff still round-trips.
  val sub2=Subscription("https://example.com/sub2");sub2.recordFailure309(now)
  val d2=StoreData.Data();(d2.subscriptions)!!.add(sub2)
  val back2=StoreData.decode(StoreData.encode(d2))!!.subscriptions!![0]!!
  check("v311qa legit retry roundtrip",back2.nextRetryAt==now+15*60000L&&back2.consecutiveFailures==1)
  // rotate309 must not crash/pad on short data (vc31100 did).
  val px=byteArrayOf(1,2,3,4,5,6)
  check("v311qa rotate270 exact",QrDecode.rotate309(px,3,2,270)!!.contentEquals(QrDecode.rotate(px,3,2,270)!!))
  // vc31200 changed short-data semantics to null (was empty).
  check("v311qa rotate short safe",QrDecode.rotate309(byteArrayOf(1,2),3,2,180)==null)
  check("v311qa rotate null",QrDecode.rotate309(null,3,2,90)==null)
  println("V311QaTest passed=$passed failed=$failed");if(failed>0)System.exit(1)
 }
}
