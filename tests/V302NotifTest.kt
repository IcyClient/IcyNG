package com.ali.icyng
import java.nio.file.*
object V302NotifTest {
 var passed=0; var failed=0
 fun check(n:String,c:Boolean){ if(c){passed++;println("PASS "+n)} else {failed++;println("FAIL "+n)} }
 fun read(p:String)=String(Files.readAllBytes(Paths.get(p)),Charsets.UTF_8)
 @JvmStatic fun main(a:Array<String?>?){

  val svc=read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
  val l10n=read("app/src/main/java/com/ali/icyng/L10n.kt")
  check("wrapenglish-exists",l10n.contains("fun wrapEnglish")&&l10n.contains("Locale.ENGLISH"))
  check("notif-uses-english",svc.contains("L10n.wrapEnglish(this)")&&!svc.contains("L10n.wrap(this)"))
  fun strings(d:String):Map<String,String>{val m=HashMap<String,String>();for(x in Regex("<string name=\"([^\"]+)\">(.*?)</string>",RegexOption.DOT_MATCHES_ALL).findAll(read("app/src/main/res/$d/strings.xml")))m[x.groupValues[1]]=x.groupValues[2];return m}
  val en=strings("values"); val fa=strings("values-fa")
  val used=Regex("R.string.([a-z0-9_]+)").findAll(svc.substring(svc.indexOf("buildNotification"))).map{it.groupValues[1]}.toSet()
  check("notif-strings-english-source",used.isNotEmpty()&&used.all{en.containsKey(it)})
  check("fa-differs-so-english-matters",used.any{fa[it]!=null&&fa[it]!=en[it]})
  check("latin-digits-speed",L10n.speed(null,1536L).contains("1.5"))
  println("RESULT passed=$passed failed=$failed")
  if(failed>0) kotlin.system.exitProcess(1)
 }
}
