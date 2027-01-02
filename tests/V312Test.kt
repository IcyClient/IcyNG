package com.ali.icyng
import java.io.*
import java.util.zip.*
object V312Test{
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 @JvmStatic fun main(a:Array<String?>?){
  val root=File(System.getProperty("user.dir"));fun read(p:String)=File(root,p).readText()
  // F12 backup verify with stripped fields
  val d=StoreData.Data();val sub=Subscription("https://example.com/sub")
  (sub.customHeaders)!!["Authorization"]="dummy";sub.allowInsecureHttp=true
  (d.subscriptions)!!.add(sub);val payload=StoreData.encode(d)!!
  val env=Backup.encrypt("longpassword123",payload)!!
  check("v312 backup verify stripped",Backup.verifyExportRoundtrip("longpassword123",env,payload))
  val dec=Backup.decrypt("longpassword123",env,System.currentTimeMillis())!!
  check("v312 backup stripped fields gone",!dec.contains("dummy")&&!dec.contains("allowInsecureHttp\":true"))
  check("v312 backup verify wrong pass",!Backup.verifyExportRoundtrip("wrongpassword123",env,payload))
  // cookie jar
  val jar=Subscription.Companion.CookieJar309();val now=1000000000000L
  jar.absorb("sid=abc; Path=/; Secure","https://panel.example.com/sub",now)
  jar.absorb("pref=x; Path=/api","https://panel.example.com/api/sub",now)
  check("v312 cookie same host",jar.headerFor("https://panel.example.com/other",now)=="sid=abc")
  check("v312 cookie cross origin withheld",jar.headerFor("https://evil.example.com/",now)==null)
  check("v312 cookie secure withheld http",jar.headerFor("http://panel.example.com/",now)==null)
  check("v312 cookie path scoped",jar.headerFor("https://panel.example.com/api/x",now)?.contains("pref=x")==true)
  jar.absorb("sid=; Path=/; Max-Age=0","https://panel.example.com/",now)
  check("v312 cookie deleted",jar.headerFor("https://panel.example.com/",now)==null)
  jar.absorb("a=1; Domain=other.example.com","https://panel.example.com/",now)
  check("v312 cookie foreign domain rejected",jar.headerFor("https://panel.example.com/",now)==null)
  // header merge
  check("v312 merge ce combines",Subscription.mergeDupHeader309("content-encoding","gzip","gzip")=="gzip, gzip")
  check("v312 merge set-cookie combines",Subscription.mergeDupHeader309("set-cookie","a=1","b=2")=="a=1\nb=2")
  check("v312 merge conflict throws",try{Subscription.mergeDupHeader309("location","/a","/b");false}catch(e:Exception){true})
  // encoding: double gzip, raw deflate, layers, cap
  fun gz(b:ByteArray):ByteArray{val o=ByteArrayOutputStream();GZIPOutputStream(o).use{it.write(b)};return o.toByteArray()}
  val plain="hello-sub".toByteArray()
  check("v312 double gzip",String(Subscription.decodeContentEncoding(gz(gz(plain)),"gzip, gzip")!!)=="hello-sub")
  val rawOut=ByteArrayOutputStream();DeflaterOutputStream(rawOut,Deflater(Deflater.DEFAULT_COMPRESSION,true)).use{it.write(plain)}
  check("v312 raw deflate",String(Subscription.decodeContentEncoding(rawOut.toByteArray(),"deflate")!!)=="hello-sub")
  val zlOut=ByteArrayOutputStream();DeflaterOutputStream(zlOut).use{it.write(plain)}
  check("v312 zlib deflate",String(Subscription.decodeContentEncoding(zlOut.toByteArray(),"deflate")!!)=="hello-sub")
  check("v312 layers cap",try{Subscription.decodeContentEncoding(plain,"gzip,gzip,gzip,gzip");false}catch(e:Exception){true})
  check("v312 expansion cap",try{Subscription.decodeContentEncoding(gz(ByteArray(3*1024*1024)),"gzip");false}catch(e:Exception){true})
  check("v312 unsupported encoding",try{Subscription.decodeContentEncoding(plain,"br");false}catch(e:Exception){true})
  // duplicate userinfo keys first wins
  val s2=Subscription("https://example.com/s")
  s2.applyHeaders(mutableMapOf("subscription-userinfo" to "upload=10; upload=999; total=100"))
  check("v312 userinfo dup first wins",s2.uploadBytes==10L&&s2.totalBytes==100L)
  // merge removedIds
  val sub3=Subscription("https://example.com/s3")
  val old=Profile.parse("vless://11111111-1111-4111-8111-111111111111@old.example.com:443#old")!!
  old.subscriptionId=sub3.id;old.manual=false
  val fresh=Profile.parse("vless://22222222-2222-4222-8222-222222222222@new.example.com:443#new")!!
  val mr=Subscription.merge(mutableListOf(old),sub3,mutableListOf(fresh),"",false)!!
  check("v312 merge removedIds",mr.removed==1&&(mr.removedIds)!!.contains(old.id))
  // QR rotate validation
  check("v312 rotate 45 rejected",QrDecode.rotate309(ByteArray(16),4,4,45)==null)
  check("v312 rotate short rejected",QrDecode.rotate309(ByteArray(3),4,4,90)==null)
  check("v312 rotate 90 ok",QrDecode.rotate309(ByteArray(16){it.toByte()},4,4,90)?.size==16)
  // gateway avoid port
  val probe=java.net.ServerSocket(0);val avoidPort=probe.localPort;probe.close()
  val gw=EngineSocksGateway(9,"u","longpassword123")
  val gp=gw.start(setOf(avoidPort));gw.stop()
  check("v312 gateway avoids port",gp!=avoidPort&&gp>0)
  // dataEncPrev generations
  check("v312 dataEncPrev key",StoreData.BACKUP_KEYS[0]=="dataEncPrev"&&StoreData.MAX_GENERATIONS==4)
  // nested rejected propagation
  val nested=Profile.parseImportResult("[\"{\\\"outbounds\\\":[{\\\"type\\\":\\\"direct\\\",\\\"tag\\\":\\\"d\\\"},{\\\"type\\\":\\\"vless\\\",\\\"tag\\\":\\\"v\\\",\\\"server\\\":\\\"example.com\\\",\\\"server_port\\\":443,\\\"uuid\\\":\\\"11111111-1111-4111-8111-111111111111\\\"}]}\"]")!!
  check("v312 nested rejected propagated",nested.rejected>=1)
  // source guards
  check("v312 commit catch",read("app/src/main/java/com/ali/icyng/MainActivity.kt").contains("existingIds312"))
  check("v312 truncated not success",read("app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt").contains("Truncated is not success"))
  check("v312 consent refresh clear",read("app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt").contains("removedIds"))
  check("v312 cookie wired",read("app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt").contains("cookieJar309"))
  println("V312 passed=$passed failed=$failed")
  if(failed>0)System.exit(1)
 }
}
