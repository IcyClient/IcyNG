package com.ali.icyng
import java.io.File
import java.net.*
object V308Test{
 private var passed=0;private var failed=0
 private fun check(n:String,c:Boolean){if(c){passed++;println("PASS $n")}else{failed++;println("FAIL $n")}}
 @JvmStatic fun main(a:Array<String?>?){
  // fake upstream echo socks
  val up=ServerSocket(0,50,InetAddress.getByName("127.0.0.1"))
  Thread({while(!up.isClosed){try{val c=up.accept();Thread({
    val i=c.getInputStream();val o=c.getOutputStream();val g=ByteArray(3);i.read(g)
    o.write(byteArrayOf(5,0));val h=ByteArray(4);i.read(h)
    val al=when(h[3].toInt()){1->4;3->i.read();4->16;else->0};val ab=ByteArray(al);i.read(ab);val pb=ByteArray(2);i.read(pb)
    o.write(byteArrayOf(5,0,0,1,127,0,0,1,0,0));o.flush()
    val b=ByteArray(1024);val n=i.read(b);if(n>0){o.write(b,0,n);o.flush()};c.close()
  }).apply{isDaemon=true}.start()}catch(_:Throwable){}}}).apply{isDaemon=true}.start()
  val gw=EngineSocksGateway(up.localPort,"u308","p308secret");val gp=gw.start()
  // noauth rejected
  var s=Socket("127.0.0.1",gp);s.soTimeout=3000;s.getOutputStream().write(byteArrayOf(5,1,0));s.getOutputStream().flush()
  val r1=ByteArray(2);var o1=0;while(o1<2){val n=s.getInputStream().read(r1,o1,2-o1);if(n<0)break;o1+=n};check("v308 gateway noauth rejected",r1[1].toInt()==-1);s.close()
  // wrong pass
  s=Socket("127.0.0.1",gp);s.soTimeout=3000;val o=s.getOutputStream();val i=s.getInputStream()
  o.write(byteArrayOf(5,1,2));o.flush();i.read(ByteArray(2))
  o.write(byteArrayOf(1,4)+ "u308".toByteArray()+byteArrayOf(5)+"wrong".toByteArray());o.flush()
  val r2=ByteArray(2);var o2=0;while(o2<2){val n=i.read(r2,o2,2-o2);if(n<0)break;o2+=n};check("v308 gateway wrong pass rejected",r2[1].toInt()==1);s.close()
  // auth ok echo via Health socksConnect
  val ok=Health.socksConnect(gp,"u308","p308secret","example.com",443,3000)!!
  ok.getOutputStream().write("ping308".toByteArray());ok.getOutputStream().flush()
  val buf=ByteArray(7);var off=0;while(off<7){val n=ok.getInputStream().read(buf,off,7-off);if(n<0)break;off+=n}
  check("v308 gateway auth echo",String(buf)=="ping308");ok.close();gw.stop();up.close()
  // SNI fallback host
  val prof=Profile.parseImport("vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&type=ws&host=cdn.example.com#t")!![0]!!
  check("v308 sni fallback host",XrayConfig.tlsSettings(prof)!!.contains("cdn.example.com"))
  // Iran proxy-only scope + geoip strategy
  val opt308=XrayConfig.Options();opt308.iranBypass=true;opt308.proxyOnly=true
  val cfg=XrayConfig.build(prof,opt308)!!
  check("v308 iran proxy scope",cfg.contains("socks-in")&&cfg.contains("geoip:ir"))
  // qa-fixed basis keeps IPIfNonMatch for Iran-direct (all-info audit); vc308 expectation updated with reason
  check("v308 geoip preset forced resolve (qa basis)",cfg.contains("IPIfNonMatch"))
  // widget colors + service wiring source guards
  val root=File(System.getProperty("user.dir"))
  fun read(p:String)=File(root,p).readText()
  check("v308 widget green",read("app/src/main/res/drawable/widget_bg_green.xml").contains("#22C55E"))
  check("v308 widget red",read("app/src/main/res/drawable/widget_bg_red.xml").contains("#EF4444"))
  check("v308 gateway wired",read("app/src/main/java/com/ali/icyng/IcyVpnService.kt").contains("EngineSocksGateway((aetherEngine)!!.socketPathForPort(enginePort)"))
  check("v308 no plain backup",!read("app/src/main/java/com/ali/icyng/IcyVpnService.kt").contains("dataPlainBackup"))
  println("V308Test passed=$passed failed=$failed")
  if(failed>0)System.exit(1)
 }
}
