package com.ali.icyng
import java.io.*
object V315QaTest{
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 @JvmStatic fun main(a:Array<String?>?){
  val root=File(System.getProperty("user.dir"));fun read(p:String)=File(root,p).readText()
  val s=1000000000L
  // Burst then stall: window runs to the phase cap/deadline,
  // not to the last ACK/byte (vc31500 hid the stall).
  check("v315qa stall window to cap",SpeedTest.phaseWindowMs(1*s,13*s/10,13*s,20*s)==12000L)
  // Early honest completion: window ends at snapshot, not cap.
  check("v315qa early window to snapshot",SpeedTest.phaseWindowMs(1*s,39*s/10,13*s,4*s)==3000L)
  // Activity after the deadline still counts to its real end.
  check("v315qa late ack window",SpeedTest.phaseWindowMs(1*s,27*s/2,13*s,14*s)==12500L)
  check("v315qa empty window",SpeedTest.phaseWindowMs(0L,5*s,13*s,20*s)==0L&&SpeedTest.phaseWindowMs(2*s,1*s,13*s,20*s)==0L)
  check("v315qa snapshot alive guard",SpeedTest.snapshotComplete(0)&&!SpeedTest.snapshotComplete(1))
  val st=read("app/src/main/java/com/ali/icyng/SpeedTest.kt")
  check("v315qa upload uses phase window",st.contains("var ulMs: Long = phaseWindowMs"))
  check("v315qa download uses phase window",st.contains("var dlMs: Long = phaseWindowMs"))
  check("v315qa alive guards bps",st.contains("snapshotComplete(dlAlive)")&&st.contains("snapshotComplete(ulAlive)"))
  // Download clock starts before the first read, so the first
  // chunk's bytes are not free.
  check("v315qa dl clock before read",st.indexOf("(dlFirst)!!.compareAndSet") in 0 until st.indexOf("__loop8@"))
  check("v315qa join interrupt cancels",st.contains("catch (e: InterruptedException)")&&st.contains("Thread.currentThread().interrupt()"))
  println("V315Qa passed=$passed failed=$failed")
  if(failed>0)System.exit(1)
 }
}
