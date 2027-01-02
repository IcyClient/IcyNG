package com.ali.icyng
import java.io.File
object V314QaTest{
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 @JvmStatic fun main(a:Array<String?>?){
  val root=File(System.getProperty("user.dir"));fun read(p:String)=File(root,p).readText()
  val now=1000000000000L
  // vc31400 cookie reimplementation was case-sensitive on the
  // prefixes and lacked the qa vc31200 rules; merged tree keeps
  // the stricter qa jar.
  val jar=Subscription.Companion.CookieJar309()
  jar.absorb("__secure-a=1; Path=/","https://panel.example.com/",now)
  check("v314qa lowercase secure prefix enforced",jar.headerFor("https://panel.example.com/",now)==null)
  jar.absorb("__HOST-b=2; Path=/api; Secure","https://panel.example.com/api",now)
  check("v314qa lowercase host prefix enforced",jar.headerFor("https://panel.example.com/api",now)==null)
  jar.absorb("sid=evil; Path=/; Secure","http://panel.example.com/sub",now)
  check("v314qa secure-from-http rejected",jar.headerFor("https://panel.example.com/",now)==null)
  jar.absorb("pref=x; Path=/","https://panel.example.com/",now)
  check("v314qa https cookie withheld on http",jar.headerFor("http://panel.example.com/",now)==null)
  jar.absorb("pref=; Path=/; Max-Age=0","http://panel.example.com/",now)
  check("v314qa http cannot delete https cookie",jar.headerFor("https://panel.example.com/",now)=="pref=x")
  // Jar cap evicts oldest; a session cookie arriving after junk
  // is stored, not rejected (vc31400 shipped reject-new at 50).
  val jar2=Subscription.Companion.CookieJar309()
  for(i in 0 until 70)jar2.absorb("c$i=$i; Path=/","https://panel.example.com/",now)
  jar2.absorb("session=ok; Path=/","https://panel.example.com/",now)
  check("v314qa jar capped 64",jar2.cookies.size==64)
  check("v314qa jar evicts oldest keeps session",jar2.cookies.any{it.name=="session"}&&jar2.cookies.none{it.name=="c0"})
  // Identity shrink guard (vc31400) kept, but the first refresh
  // after the user sets an address override must not guard:
  // fresh ids are override-twin ids, overlap counted via twins.
  fun prof(i:Int,host:String):Profile{val p=Profile.parse("vless://11111111-1111-4111-8111-1111111111"+(10+i)+"@"+host+i+".example.com:443#n"+i)!!;p.subscriptionId="s314qa";p.manual=false;return p}
  val cur=ArrayList<Profile?>();for(i in 0 until 10)cur.add(prof(i,"h"))
  val sub=Subscription();sub.id="s314qa";sub.url="https://example.com/sub";sub.overrideAddress="override.example.com"
  val fresh=ArrayList<Profile?>();for(i in 0 until 10)fresh.add(prof(i,"h"))
  val mr=Subscription.merge(ArrayList(cur),sub,fresh,cur[0]!!.id,false)!!
  check("v314qa override twin not identity-guarded",!mr.shrinkGuarded)
  check("v314qa override refresh no duplicates",mr.profiles!!.size==10&&mr.removed==0)
  // Wholesale replacement still guarded on effective ids:
  // padding with manual-colliding ids cannot lift overlap.
  val sub2=Subscription();sub2.id="s314qa";sub2.url="https://example.com/sub"
  val cur2=ArrayList<Profile?>();for(i in 0 until 10)cur2.add(prof(i,"h"))
  val manual=ArrayList<Profile?>();for(i in 0 until 6){val p=prof(30+i,"m");p.subscriptionId="";p.manual=true;manual.add(p);cur2.add(p)}
  val fresh2=ArrayList<Profile?>();for(i in 0 until 4)fresh2.add(prof(i,"h"));for(p in manual)fresh2.add(p!!.copy())
  val mr2=Subscription.merge(ArrayList(cur2),sub2,fresh2,cur2[0]!!.id,false)!!
  check("v314qa collision padding still guarded",mr2.shrinkGuarded&&mr2.removed==0)
  // Owner decision still honored in merged tree.
  val store=read("app/src/main/java/com/ali/icyng/Store.kt")
  check("v314qa no dataPlainBackup write",!store.contains("putString(\"dataPlainBackup\"")&&store.contains("remove(\"dataPlainBackup\""))
  check("v314qa no dataPlain write",!store.contains("putString(\"dataPlain\""))
  check("v314qa versionCode",read("app/build.gradle").contains("versionCode 33000"))
  println("V314Qa passed=$passed failed=$failed")
  if(failed>0)System.exit(1)
 }
}
