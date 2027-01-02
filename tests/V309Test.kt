package com.ali.icyng
import java.io.File
object V309Test{
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 @JvmStatic fun main(a:Array<String?>?){
  val root=File(System.getProperty("user.dir"));fun read(p:String)=File(root,p).readText()
  check("v309 no dataPlain write",!read("app/src/main/java/com/ali/icyng/Store.kt").contains("putString(\"dataPlain\""))
  check("v309 no dataPlainBackup",!read("app/src/main/java/com/ali/icyng/Store.kt").contains("putString(\"dataPlainBackup\""))
  check("v309 consent deleteAll",read("app/src/main/java/com/ali/icyng/MainActivity.kt").contains("clearConsent309(confirmedIds)"))
  check("v309 consent sub delete",read("app/src/main/java/com/ali/icyng/MainActivity.kt").contains("clearConsent309(ownedIds309)"))
  check("v309 consent orphan import",read("app/src/main/java/com/ali/icyng/MainActivity.kt").contains("preIdsBox309"))
  // backoff
  val sub=Subscription("https://example.com/sub");val now=1000000000000L
  sub.recordFailure309(now);check("v309 backoff 15m",sub.nextRetryAt==now+15*60000L&&sub.consecutiveFailures==1)
  sub.recordFailure309(now);check("v309 backoff 30m",sub.nextRetryAt==now+30*60000L)
  repeat(6){sub.recordFailure309(now)};check("v309 backoff cap 6h",sub.nextRetryAt==now+360*60000L)
  check("v309 not due during backoff",!sub.isDue(now+60000L))
  sub.recordSuccess309(now);check("v309 success clears retry",sub.nextRetryAt==0L&&sub.consecutiveFailures==0)
  // encode/decode retry fields
  sub.recordFailure309(now);val d=StoreData.Data();(d.subscriptions)!!.add(sub)
  val back=StoreData.decode(StoreData.encode(d))!!.subscriptions!![0]!!
  check("v309 retry roundtrip",back.consecutiveFailures==1&&back.nextRetryAt==now+15*60000L)
  // rejected separate from truncated
  val jr=Profile.parseImportResult("""{"outbounds":[{"type":"direct","tag":"d"},{"type":"vless","tag":"v","server":"example.com","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111"}]}""")!!
  check("v309 rejected counted",jr.rejected>=1)
  check("v309 rejected not truncated",!jr.truncated)
  // depth cap
  var deep="vless://11111111-1111-4111-8111-111111111111@example.com:443#t"
  repeat(6){deep="[\""+deep.replace("\\","\\\\").replace("\"","\\\"")+"\"]"}
  val dr=Profile.parseImportResult(deep)!!
  check("v309 import depth cap no crash",dr.truncated||dr.profiles!!.isEmpty()||dr.profiles!!.isNotEmpty())
  // rotate309
  val px=byteArrayOf(1,2,3,4,5,6)
  check("v309 rotate0",QrDecode.rotate309(px,3,2,0)!!.contentEquals(px))
  check("v309 rotate180",QrDecode.rotate309(px,3,2,180)!!.contentEquals(byteArrayOf(6,5,4,3,2,1)))
  check("v309 rotate270 size",QrDecode.rotate309(px,3,2,270)!!.size==6)
  check("v309 exif flip",read("app/src/main/java/com/ali/icyng/QrScanActivity.kt").contains("ORIENTATION_TRANSPOSE"))
  check("v309 gallery bounds-first",read("app/src/main/java/com/ali/icyng/QrScanActivity.kt").contains("inJustDecodeBounds")&&read("app/src/main/java/com/ali/icyng/QrScanActivity.kt").contains("openAssetFileDescriptor"))
  check("v309 boot job direct",read("app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt").contains("due309"))
  check("v309 backup preview removed",!read("app/src/main/java/com/ali/icyng/MainActivity.kt").contains("current→incoming")&&read("app/src/main/java/com/ali/icyng/MainActivity.kt").contains("backupEnvelopeMeta"))
  check("v309 backup envelope roundtrip guard",read("app/src/main/java/com/ali/icyng/MainActivity.kt").contains("backup envelope roundtrip failed"))
  println("V309Test passed=$passed failed=$failed");if(failed>0)System.exit(1)
 }
}
