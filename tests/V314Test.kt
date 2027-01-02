package com.ali.icyng
import java.io.*
object V314Test{
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 @JvmStatic fun main(a:Array<String?>?){
  val root=File(System.getProperty("user.dir"));fun read(p:String)=File(root,p).readText()
  // Identity shrink: same-size wholesale replacement guarded.
  val sub=Subscription();sub.id="s314";sub.url="https://example.com/sub"
  fun prof(i:Int,host:String):Profile{val p=Profile.parse("vless://11111111-1111-4111-8111-1111111111"+(10+i)+"@"+host+i+".example.com:443#n"+i)!!;p.subscriptionId="s314";p.manual=false;return p}
  val cur=ArrayList<Profile?>();for(i in 0 until 10)cur.add(prof(i,"h"))
  val replaced=ArrayList<Profile?>();for(i in 0 until 10)replaced.add(prof(i,"x"))
  val mr=Subscription.merge(ArrayList(cur),sub,replaced,cur[0]!!.id,false)!!
  check("v314 identity shrink guarded",mr.shrinkGuarded&&mr.removed==0)
  val mostly=ArrayList<Profile?>();for(i in 0 until 8)mostly.add(cur[i]!!.copy());mostly.add(prof(20,"x"));mostly.add(prof(21,"x"))
  val mr2=Subscription.merge(ArrayList(cur),sub,mostly,cur[0]!!.id,false)!!
  check("v314 mostly-same not guarded",!mr2.shrinkGuarded&&mr2.removed==2)
  // Cookie prefixes/path boundary/max-age overflow/jar cap.
  val jar=Subscription.Companion.CookieJar309();val now=1000000000000L
  jar.absorb("__Secure-a=1; Path=/","https://panel.example.com/",now)
  check("v314 secure prefix requires Secure",jar.headerFor("https://panel.example.com/",now)==null)
  jar.absorb("__Secure-a=1; Path=/; Secure","https://panel.example.com/",now)
  check("v314 secure prefix ok",jar.headerFor("https://panel.example.com/",now)=="__Secure-a=1")
  jar.absorb("__Host-b=2; Path=/api; Secure","https://panel.example.com/api",now)
  check("v314 host prefix path rejected",jar.headerFor("https://panel.example.com/api",now)?.contains("__Host-b")!=true)
  jar.absorb("p=1; Path=/api","https://panel.example.com/api",now)
  check("v314 path boundary",jar.headerFor("https://panel.example.com/apix",now)?.contains("p=1")!=true)
  check("v314 path exact",jar.headerFor("https://panel.example.com/api",now)?.contains("p=1")==true)
  jar.absorb("big=1; Path=/; Max-Age=999999999999999","https://panel.example.com/",now)
  check("v314 max-age overflow capped",jar.cookies.any{it.name=="big"&&it.expiresMs>now&&it.expiresMs<=now+31536000000L})
  val jar2=Subscription.Companion.CookieJar309()
  for(i in 0 until 60)jar2.absorb("c$i=$i; Path=/","https://panel.example.com/",now)
  // qa vc31400: merged jar cap is 64 with oldest evicted
  // (vc31400 shipped reject-new at 50); 60 cookies all fit.
  check("v314 jar cap qa64",jar2.cookies.size==60)
  check("v314 versionCode",read("app/build.gradle").contains("versionCode 33000"))
  println("V314 passed=$passed failed=$failed")
  if(failed>0)System.exit(1)
 }
}
