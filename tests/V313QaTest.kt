package com.ali.icyng
import java.io.*
import java.net.*
object V313QaTest{
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 @JvmStatic fun main(a:Array<String?>?){
  val root=File(System.getProperty("user.dir"));fun read(p:String)=File(root,p).readText()
  // Purge plan: never evict an existing encrypted corrupt
  // generation; dedupe by decrypted plaintext (crash/retry
  // re-encrypts under a fresh IV); no free slot keeps plain.
  check("v313qa purge free slots",
   StoreData.corruptPurgePlan(listOf(null,null,null),listOf(null,null,null),
    listOf("p1","p2",null))==listOf(0,1,-2))
  check("v313qa purge no evict when full",
   StoreData.corruptPurgePlan(listOf("e1","e2","e3"),listOf("x","y","z"),
    listOf("p1"))==listOf(-1))
  check("v313qa purge dedupe by plaintext",
   StoreData.corruptPurgePlan(listOf("e1",null,null),listOf("p1",null,null),
    listOf("p1","p2"))==listOf(-2,1))
  check("v313qa purge duplicate plain raws",
   StoreData.corruptPurgePlan(listOf(null,null,null),listOf(null,null,null),
    listOf("p1","p1","p2"))==listOf(0,-2,1))
  check("v313qa purge undecryptable slot not free",
   StoreData.corruptPurgePlan(listOf("e1","e2",null),listOf(null,null,null),
    listOf("p1","p2"))==listOf(2,-1))
  val store=read("app/src/main/java/com/ali/icyng/Store.kt")
  check("v313qa purge uses plan",store.contains("corruptPurgePlan("))
  check("v313qa purge no rotate-in",!store.contains(
   "preserveCorruptGenerations(StoreData.CORRUPT_KEYS, enc)"))
  check("v313qa blank sub id rejected",
   store.contains("(sub.id ?: \"\").isBlank()"))
  // Gateway: malformed upstream reply (bad version) is NOT
  // forwarded to the client; client gets a SOCKS error.
  val up=ServerSocket(0,50,InetAddress.getByAddress(byteArrayOf(127,0,0,1)))
  val upThread=Thread({
   try{
    val s=up.accept();val i=s.getInputStream();val o=s.getOutputStream()
    val g=ByteArray(3);var off=0;while(off<3){val n=i.read(g,off,3-off);if(n<0)break;off+=n}
    o.write(byteArrayOf(5,0));o.flush()
    val req=ByteArray(10);off=0;while(off<10){val n=i.read(req,off,10-off);if(n<0)break;off+=n}
    o.write(byteArrayOf(4,0,0,1,127,0,0,1,0,80));o.flush()
    Thread.sleep(300);s.close()
   }catch(_:Throwable){}
  }).apply{isDaemon=true;start()}
  val gw=EngineSocksGateway(up.localPort,"u","longpassword123")
  val gp=gw.start()
  var reply=ByteArray(0)
  try{
   val c=Socket("127.0.0.1",gp);c.soTimeout=5000
   val o=c.getOutputStream();val i=c.getInputStream()
   o.write(byteArrayOf(5,1,2));o.flush();i.read();i.read()
   o.write(byteArrayOf(1,1,117,15)+"longpassword123".toByteArray());o.flush();i.read();i.read()
   o.write(byteArrayOf(5,1,0,1,127,0,0,1,0,80));o.flush()
   val buf=ByteArray(64);val n=i.read(buf)
   if(n>0)reply=buf.copyOf(n)
   c.close()
  }catch(_:Throwable){}
  check("v313qa gateway bad reply not forwarded",
   reply.size>=2&&reply[0].toInt()==5&&reply[1].toInt()==1)
  gw.stop();up.close()
  val gwSrc=read("app/src/main/java/com/ali/icyng/EngineSocksGateway.kt")
  // Reaudit 12: ONE absolute 10s deadline from accept for
  // the whole handshake (pre-auth wait, greeting, auth,
  // request, upstream greeting/auth/reply); every stage
  // re-arms its socket timeout with the time LEFT via
  // handshakeRemainingMs(deadline, ...), never a fresh
  // per-read budget a slow-drip peer could reset.
  check("v313qa gateway handshake deadline",
   gwSrc.contains("TOTAL_HANDSHAKE_TIMEOUT_MS = 10_000")&&
   gwSrc.contains("val deadline = System.currentTimeMillis() +")&&
   gwSrc.contains("handshakeRemainingMs(deadline,")&&
   gwSrc.contains("authenticate(cin, cout, deadline,")&&
   gwSrc.contains("readFully(uin, 2, deadline, setUpTimeout)")&&
   gwSrc.contains("readFully(uin, 4, deadline, setUpTimeout)")&&
   !gwSrc.contains("hsDeadline"))
  println("V313Qa passed=$passed failed=$failed")
  if(failed>0)System.exit(1)
 }
}
