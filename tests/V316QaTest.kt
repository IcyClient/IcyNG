package com.ali.icyng
import java.io.*
import java.net.*
import java.util.concurrent.*
object V316QaTest{
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 private fun readN(i:InputStream,n:Int):ByteArray{val b=ByteArray(n);var o=0;while(o<n){val r=i.read(b,o,n-o);if(r<0)break;o+=r};return b.copyOf(o)}
 @JvmStatic fun main(a:Array<String?>?){
  val root=File(System.getProperty("user.dir"));fun read(p:String)=File(root,p).readText()
  val modeRef=java.util.concurrent.atomic.AtomicReference("echo")
  val received=ConcurrentLinkedQueue<String>()
  val up=ServerSocket(0,50,InetAddress.getByName("127.0.0.1"))
  Thread{while(!up.isClosed){try{val c=up.accept();Thread{try{
   val i=c.getInputStream();val o=c.getOutputStream()
   readN(i,3);o.write(byteArrayOf(5,0));o.flush()
   readN(i,10)
   if(modeRef.get()=="reserved"){o.write(byteArrayOf(5,0,1,1,127,0,0,1,0,80));o.flush();Thread.sleep(300)}
   else if(modeRef.get()=="halfclose"){
    o.write(byteArrayOf(5,0,0,1,127,0,0,1,0,80));o.flush()
    o.write("hi".toByteArray());o.flush();c.shutdownOutput()
    val b=ByteArray(64);val n=i.read(b);if(n>0)received.add(String(b,0,n))
    Thread.sleep(200)
   }else{
    o.write(byteArrayOf(5,0,0,1,127,0,0,1,0,80));o.flush()
    val b=ByteArray(64);while(true){val n=i.read(b);if(n<0)break;o.write(b,0,n);o.flush()}
   }
  }catch(_:Throwable){}finally{try{c.close()}catch(_:Throwable){}}}.apply{isDaemon=true}.start()}catch(_:Throwable){}}}.apply{isDaemon=true}.start()
  val gw=EngineSocksGateway(up.localPort,"user316q","pass316qsecret")
  val p1=gw.start();check("v316qa start",p1>0)
  fun authSock(port:Int,user:String="user316q",pass:String="pass316qsecret"):Socket{
   val s=Socket("127.0.0.1",port);s.soTimeout=4000
   val o=s.getOutputStream();val i=s.getInputStream()
   o.write(byteArrayOf(5,1,2));o.flush();readN(i,2)
   o.write(byteArrayOf(1,user.length.toByte())+user.toByteArray()+byteArrayOf(pass.length.toByte())+pass.toByteArray());o.flush()
   return s
  }
  fun connect(s:Socket):ByteArray{
   s.getOutputStream().write(byteArrayOf(5,1,0,1,127,0,0,1,0,80));s.getOutputStream().flush()
   return readN(s.getInputStream(),10)
  }
  // 1) second start: same port, established connection survives
  //    (vc316 shipped stop()-first dropped live clients + port)
  val s1=authSock(p1);check("v316qa auth ok",readN(s1.getInputStream(),2)[1].toInt()==0)
  val rep1=connect(s1);check("v316qa connect ok",rep1.size==10&&rep1[1].toInt()==0)
  val p2=gw.start();check("v316qa second start same port",p2==p1)
  s1.getOutputStream().write("ping".toByteArray());s1.getOutputStream().flush()
  check("v316qa live conn survives second start",String(readN(s1.getInputStream(),4))=="ping")
  s1.close()
  // 2) upstream reserved byte: error reply, reserved not forwarded
  modeRef.set("reserved")
  val s2=authSock(p1);readN(s2.getInputStream(),2)
  val rep2=connect(s2)
  check("v316qa upstream reserved not forwarded",rep2.size==10&&rep2[1].toInt()==1&&rep2[2].toInt()==0)
  s2.close();modeRef.set("echo")
  // 3) auth-failure delay must not hold pre-auth slots: 32 wrong
  //    auths in their 250ms delay, legitimate auth still succeeds
  val bad=mutableListOf<Socket>()
  for(k in 0 until 32){val bs=authSock(p1,pass="wrongpass");bad.add(bs)}
  Thread.sleep(120)
  var legitOk=false
  try{val ls=authSock(p1);legitOk=readN(ls.getInputStream(),2)[1].toInt()==0;ls.close()}catch(_:Throwable){}
  check("v316qa legit auth during auth-fail delays",legitOk)
  bad.forEach{try{it.close()}catch(_:Throwable){}}
  Thread.sleep(400)
  // 4) half-close: upstream FIN must not truncate client upload
  modeRef.set("halfclose")
  val s4=authSock(p1);readN(s4.getInputStream(),2)
  val rep4=connect(s4);check("v316qa halfclose connect",rep4.size==10&&rep4[1].toInt()==0)
  val hi=readN(s4.getInputStream(),2)
  val eof=s4.getInputStream().read()
  check("v316qa halfclose data+eof",String(hi)=="hi"&&eof<0)
  s4.getOutputStream().write("more".toByteArray());s4.getOutputStream().flush()
  var gotMore=false;for(k in 0 until 20){if(received.contains("more")){gotMore=true;break};Thread.sleep(100)}
  check("v316qa upload after upstream FIN not truncated",gotMore)
  s4.close();modeRef.set("echo")
  // 5) stop+restart cycles leak no accept threads
  gw.stop();Thread.sleep(200)
  val p3=gw.start();check("v316qa restart works",p3>0)
  gw.stop();Thread.sleep(200);gw.start();Thread.sleep(300)
  val acceptThreads=Thread.getAllStackTraces().keys.count{it.name=="engine-gateway-accept"&&it.isAlive}
  check("v316qa one accept thread after restarts",acceptThreads==1)
  gw.stop();up.close()
  val src=read("app/src/main/java/com/ali/icyng/EngineSocksGateway.kt")
  check("v316qa stop synchronized",src.contains("@Synchronized fun stop()"))
  check("v316qa accept generation guard",src.contains("server === s"))
  check("v316qa versionCode",read("app/build.gradle").contains("versionCode 33000"))
  println("V316Qa passed=$passed failed=$failed");if(failed>0)System.exit(1)
 }
}
