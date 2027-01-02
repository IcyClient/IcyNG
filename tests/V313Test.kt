package com.ali.icyng
import java.io.*
import java.net.*
object V313Test{
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 @JvmStatic fun main(a:Array<String?>?){
  val root=File(System.getProperty("user.dir"));fun read(p:String)=File(root,p).readText()
  // Gateway: upstream accepts but never speaks -> handshake must
  // time out (slot freed), not hang forever. Reaudit 12: the
  // budget is ONE absolute 10s deadline from accept (not the
  // old 5s upstream-only hsDeadline), and expiry now answers
  // with a SOCKS error reply before closing instead of a
  // silent drop.
  val silent=ServerSocket(0,50,InetAddress.getByAddress(byteArrayOf(127,0,0,1)))
  val held=java.util.Collections.synchronizedList(mutableListOf<Socket>())
  val acc=Thread({try{while(true)held.add(silent.accept())}catch(_:Throwable){}}).apply{isDaemon=true;start()}
  val gw=EngineSocksGateway(silent.localPort,"u","longpassword123")
  val gp=gw.start()
  val t0=System.currentTimeMillis()
  var closed=false
  var errReply=false
  try{
   val c=Socket("127.0.0.1",gp);c.soTimeout=15000
   val o=c.getOutputStream();val i=c.getInputStream()
   o.write(byteArrayOf(5,1,2));o.flush()
   val g=ByteArray(2);var off=0;while(off<2){val n=i.read(g,off,2-off);if(n<0)break;off+=n}
   check("v313 gateway auth method",g[0].toInt()==5&&g[1].toInt()==2)
   o.write(byteArrayOf(1,1,117,15)+ "longpassword123".toByteArray());o.flush()
   val ar=ByteArray(2);off=0;while(off<2){val n=i.read(ar,off,2-off);if(n<0)break;off+=n}
   check("v313 gateway auth ok",ar[1].toInt()==0)
   o.write(byteArrayOf(5,1,0,1,127,0,0,1,0,80));o.flush()
   val rb=ByteArray(64);var rn=0
   while(true){val n=i.read(rb,rn,64-rn);if(n<0){closed=true;break};rn+=n;if(rn>=64)break}
   errReply=rn>=2&&rb[0].toInt()==5&&rb[1].toInt()!=0
   c.close()
  }catch(e:SocketTimeoutException){closed=false}catch(e:Throwable){closed=true}
  val elapsed=System.currentTimeMillis()-t0
  // Bounded both sides: not the old 5s upstream budget, not
  // a hang -- the absolute 10s-from-accept deadline fires.
  check("v313 gateway upstream handshake timeout",
   (closed||errReply)&&elapsed>=9000&&elapsed<14000)
  gw.stop();silent.close();held.forEach{try{it.close()}catch(_:Throwable){}}
  // Source guards: encrypted-only legacy cleanup, reply guards.
  val store=read("app/src/main/java/com/ali/icyng/Store.kt")
  check("v313 purge legacy plain wired",store.contains("purgeLegacyPlain313()"))
  check("v313 plain corrupt re-encrypted",store.contains("PLAIN_CORRUPT_KEYS")&&store.contains("encrypt(raw)"))
  val gwSrc=read("app/src/main/java/com/ali/icyng/EngineSocksGateway.kt")
  check("v313 gateway upstream timeout src",
   gwSrc.contains("TOTAL_HANDSHAKE_TIMEOUT_MS = 10_000")&&
   gwSrc.contains("handshakeRemainingMs(deadline,")&&
   gwSrc.contains("armHs()")&&
   !gwSrc.contains("hsDeadline")&&
   !gwSrc.contains("HANDSHAKE_TIMEOUT_MS = 5_000"))
  check("v313 gateway reply version guard",gwSrc.contains("respHead[0].toInt() != 5"))
  check("v313 gateway reply domain guard",gwSrc.contains("if (len == 0) return null")) // vc31300 QA: final readAddress validates before forwarding
  check("v313 sub edit ping atomic",store.contains("upsertSubscriptionClearingPing313"))
  val main=read("app/src/main/java/com/ali/icyng/MainActivity.kt")
  check("v313 sub edit uses atomic",main.contains("upsertSubscriptionClearingPing313(sub)"))
  check("v313 onresume reload ping",main.contains("F9/#102"))
  check("v313 versionCode",read("app/build.gradle").contains("versionCode 33000"))
  println("V313 passed=$passed failed=$failed")
  if(failed>0)System.exit(1)
 }
}
