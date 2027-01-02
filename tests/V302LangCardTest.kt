package com.ali.icyng
import java.nio.file.*
object V302LangCardTest {
 var passed=0; var failed=0
 fun check(n:String,c:Boolean){ if(c){passed++;println("PASS "+n)} else {failed++;println("FAIL "+n)} }
 fun read(p:String)=String(Files.readAllBytes(Paths.get(p)),Charsets.UTF_8)
 @JvmStatic fun main(a:Array<String?>?){

  val main=read("app/src/main/java/com/ali/icyng/MainActivity.kt")
  val seg=main.substring(main.indexOf("fun languageCard"),main.indexOf("fun languageCard")+4000)
  check("collapsible-body-gone",seg.contains("View.GONE")&&seg.contains("chevron"))
  check("smooth-animation",seg.contains("animate()")&&seg.contains("setDuration(180)"))
  check("current-choice-shown",seg.contains("currentName")&&seg.contains("L10n.preference"))
  check("options-preserved",seg.contains("for (code in L10n.SUPPORTED)")&&seg.contains("langOption"))
  println("RESULT passed=$passed failed=$failed")
  if(failed>0) kotlin.system.exitProcess(1)
 }
}
