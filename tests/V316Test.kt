package com.ali.icyng
import java.io.*
import java.net.*
object V316Test{
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 @JvmStatic fun main(a:Array<String?>?){
  val root=File(System.getProperty("user.dir"));fun read(p:String)=File(root,p).readText()
  // fake upstream SOCKS
  val up=ServerSocket(0,50,InetAddress.getByName("127.0.0.1"))
  Thread{while(!up.isClosed){try{val c=up.accept();Thread{try{val i=c.getInputStream();val o=c.getOutputStream();val h=ByteArray(3);var off=0;while(off<3){val n=i.read(h,off,3-off);if(n<0)break;off+=n};o.write(byteArrayOf(5,0));val r=ByteArray(10);off=0;while(off<10){val n=i.read(r,off,10-off);if(n<0)break;off+=n};o.write(byteArrayOf(5,0,0,1,127,0,0,1,0,80));o.flush();Thread.sleep(200)}catch(_:Throwable){}finally{try{c.close()}catch(_:Throwable){}}}.apply{isDaemon=true}.start()}catch(_:Throwable){}}}.apply{isDaemon=true}.start()
  val gw=EngineSocksGateway(up.localPort,"user316","pass316secret")
  val p1=gw.start();check("v316 start",p1>0)
  val p2=gw.start();check("v316 second start new port",p2>0)
  var oldClosed=false;try{Socket().use{it.connect(InetSocketAddress("127.0.0.1",p1),500)}}catch(_:Throwable){oldClosed=true}
  check("v316 old server closed no leak",oldClosed||p1==p2)
  // reserved byte rejected: auth ok then head reserved=1 -> connection closed/no reply
  fun authSock():Socket{val s=Socket("127.0.0.1",p2);s.soTimeout=3000;val o=s.getOutputStream();val i=s.getInputStream();o.write(byteArrayOf(5,1,2));o.flush();val g=ByteArray(2);i.read(g);o.write(byteArrayOf(1,7)+ "user316".toByteArray()+byteArrayOf(13)+"pass316secret".toByteArray());o.flush();val r=ByteArray(2);i.read(r);return s}
  val s1=authSock();s1.getOutputStream().write(byteArrayOf(5,1,1,1,127,0,0,1,0,80));s1.getOutputStream().flush()
  var reservedRejected=false;try{reservedRejected=s1.getInputStream().read()<0}catch(_:Throwable){reservedRejected=true}
  check("v316 reserved rejected",reservedRejected);s1.close()
  val s2=authSock();s2.getOutputStream().write(byteArrayOf(5,1,0,1,127,0,0,1,0,80));s2.getOutputStream().flush()
  val rep=ByteArray(10);var off=0;while(off<10){val n=s2.getInputStream().read(rep,off,10-off);if(n<0)break;off+=n}
  check("v316 valid connect reply",off==10&&rep[1].toInt()==0);s2.close()
  // auth failure delayed
  val t0=System.currentTimeMillis();val s3=Socket("127.0.0.1",p2);s3.soTimeout=3000;val o3=s3.getOutputStream();val i3=s3.getInputStream();o3.write(byteArrayOf(5,1,2));o3.flush();i3.read(ByteArray(2));o3.write(byteArrayOf(1,7)+"user316".toByteArray()+byteArrayOf(5)+"wrong".toByteArray());o3.flush();val r3=ByteArray(2);i3.read(r3);val dt=System.currentTimeMillis()-t0
  check("v316 auth fail delayed+rejected",r3[1].toInt()!=0&&dt>=200);s3.close()
  gw.stop();up.close()
  val src=read("app/src/main/java/com/ali/icyng/EngineSocksGateway.kt")
  check("v316 preauth cap",src.contains("preAuth = Semaphore(32)"))
  check("v316 versionCode",read("app/build.gradle").contains("versionCode 33000"))
  println("V316 passed=$passed failed=$failed");if(failed>0)System.exit(1)
 }
}
