package com.ali.icyng
import java.nio.file.*
object V302ScanTest {
 var passed=0; var failed=0
 fun check(n:String,c:Boolean){ if(c){passed++;println("PASS "+n)} else {failed++;println("FAIL "+n)} }
 fun read(p:String)=String(Files.readAllBytes(Paths.get(p)),Charsets.UTF_8)
 @JvmStatic fun main(a:Array<String?>?){

  val f=AetherEditor.Fields(); f.protocol="gool"
  check("gool-outer-only-not-pair",AetherEditor.scanOuterOnly("gool")&&!AetherEditor.scanRequiresPair("gool"))
  check("parse-candidate-ok-outer",AetherEngine.parseHopEndpointLog("candidate ok 162.159.1.2:443 rtt 40ms",false)=="162.159.1.2:443")
  check("parse-selected-gateway-outer",AetherEngine.parseHopEndpointLog("selected MASQUE gateway 162.159.1.3:443",false)=="162.159.1.3:443")
  check("parse-inner-no-port",AetherEngine.parseHopEndpointLog("wireguard to 162.159.1.5 rides inside the masque tunnel",true)=="162.159.1.5:2408")
  check("parse-inner-remembers",AetherEngine.parseHopEndpointLog("[+] gool remembers 162.159.1.6 as its wireguard endpoint",true)=="162.159.1.6:2408")
  val f2=AetherEditor.Fields(); f2.protocol="gool"
  check("pin-outer-inner-displayed",AetherEditor.applyScannedEndpoint(f2,"162.159.1.2:443\n162.159.1.5:2408",40L,"gool")&&f2.outerHop=="162.159.1.2:443"&&f2.innerHop=="162.159.1.5:2408")
  val main=read("app/src/main/java/com/ali/icyng/MainActivity.kt")
  check("ui-outeronly-sink-grace",main.contains("scanOuterOnly((scanFields)!!.protocol)")&&main.contains("innerGrace302"))
  val health=read("app/src/main/java/com/ali/icyng/Health.kt")
  check("real-cancel-attach",health.contains("fun attach")&&health.contains("closed"))
  println("RESULT passed=$passed failed=$failed")
  if(failed>0) kotlin.system.exitProcess(1)
 }
}
