package com.ali.icyng
import java.io.File
object V312QaTest{
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 @JvmStatic fun main(a:Array<String?>?){
  val root=File(System.getProperty("user.dir"));fun read(p:String)=File(root,p).readText()
  val now=1000000000000L
  // Secure cookie planted from plaintext http is rejected.
  val jar=Subscription.Companion.CookieJar309()
  jar.absorb("sid=evil; Path=/; Secure","http://panel.example.com/sub",now)
  check("v312qa secure-from-http rejected",jar.headerFor("https://panel.example.com/",now)==null)
  // __Host- prefix rules.
  jar.absorb("__Host-sid=x; Path=/api; Secure","https://panel.example.com/api",now)
  jar.absorb("__Host-sid=y; Path=/; Secure; Domain=panel.example.com","https://panel.example.com/",now)
  check("v312qa host-prefix enforced",jar.headerFor("https://panel.example.com/",now)==null)
  jar.absorb("__Host-sid=ok; Path=/; Secure","https://panel.example.com/",now)
  check("v312qa host-prefix ok",jar.headerFor("https://panel.example.com/",now)=="__Host-sid=ok")
  // http cannot delete the https-set cookie.
  jar.absorb("__Host-sid=; Path=/; Max-Age=0","http://panel.example.com/",now)
  check("v312qa http cannot delete https cookie",jar.headerFor("https://panel.example.com/",now)=="__Host-sid=ok")
  // Path boundary + https-set cookie withheld on http downgrade.
  val jar2=Subscription.Companion.CookieJar309()
  jar2.absorb("pref=x; Path=/api","https://panel.example.com/api/sub",now)
  check("v312qa path boundary",jar2.headerFor("https://panel.example.com/apixyz",now)==null)
  check("v312qa path child ok",jar2.headerFor("https://panel.example.com/api/x",now)=="pref=x")
  check("v312qa https cookie withheld http",jar2.headerFor("http://panel.example.com/api/x",now)==null)
  // Huge Max-Age clamps instead of overflowing into the past.
  val jar3=Subscription.Companion.CookieJar309()
  jar3.absorb("a=1; Path=/; Max-Age=9999999999999999","https://panel.example.com/",now)
  check("v312qa max-age clamped",jar3.headerFor("https://panel.example.com/",now)=="a=1")
  // Jar size capped.
  val jar4=Subscription.Companion.CookieJar309()
  for(i in 0 until 100) jar4.absorb("c$i=v; Path=/","https://panel.example.com/",now)
  check("v312qa jar capped",jar4.cookies.size<=64)
  // Duplicate userinfo: first wins even when malformed.
  val s=Subscription("https://example.com/s")
  s.applyHeaders(mutableMapOf("subscription-userinfo" to "upload=abc; upload=999; total=100"))
  check("v312qa userinfo malformed first wins",s.uploadBytes!=999L&&s.totalBytes==100L)
  // Empty deflate is an explicit error, not a silent empty body.
  check("v312qa empty deflate throws",try{Subscription.decodeContentEncoding(ByteArray(0),"deflate");false}catch(e:Exception){true})
  // rotate309 null semantics (vc31200) kept in merged tree.
  check("v312qa rotate 45 null",QrDecode.rotate309(ByteArray(16),4,4,45)==null)
  check("v312qa rotate short null",QrDecode.rotate309(ByteArray(3),4,4,90)==null)
  // User Cookie header merged, not replaced, in fetcher.
  val fet=read("app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt")
  check("v312qa user cookie merged",fet.contains("userCookie + \"; \" + jarCookie"))
  // Gateway start idempotent + avoid-port overload kept.
  val gw=read("app/src/main/java/com/ali/icyng/EngineSocksGateway.kt")
  check("v312qa gateway idempotent avoid",gw.contains("@Synchronized fun start(avoid:Set<Int>)")&&gw.contains("server?.let{return it.localPort}"))
  // Owner decision still honored in merged tree.
  val store=read("app/src/main/java/com/ali/icyng/Store.kt")
  check("v312qa no dataPlainBackup",!store.contains("putString(\"dataPlainBackup\""))
  check("v312qa no dataPlain write",!store.contains("putString(\"dataPlain\""))
  println("V312Qa passed=$passed failed=$failed")
  if(failed>0)System.exit(1)
 }
}
