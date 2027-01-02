package com.ali.icyng
import java.io.*
object V315Test{
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 @JvmStatic fun main(a:Array<String?>?){
  val root=File(System.getProperty("user.dir"));fun read(p:String)=File(root,p).readText()
  check("v315 rate window",SpeedTest.rateWindowMs(1000000000L,3500000000L)==2500L)
  check("v315 rate window empty",SpeedTest.rateWindowMs(0L,3500000000L)==0L&&SpeedTest.rateWindowMs(2000L,1000L)==0L)
  val st=read("app/src/main/java/com/ali/icyng/SpeedTest.kt")
  check("v315 close before snapshot",st.contains("closeAllSockets()")&&st.indexOf("closeAllSockets()")<st.indexOf("var dlBytes"))
  check("v315 upload first-write last-ack",st.contains("ulFirstWrite")&&st.contains("ulLastAck"))
  check("v315 finally closes",st.contains("finally {\n            closeAllSockets()"))
  check("v315 versionCode",read("app/build.gradle").contains("versionCode 33000"))
  println("V315 passed=$passed failed=$failed")
  if(failed>0)System.exit(1)
 }
}
