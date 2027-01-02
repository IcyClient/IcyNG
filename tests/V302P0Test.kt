package com.ali.icyng
import java.nio.file.*
object V302P0Test {
 var passed=0; var failed=0
 fun check(n:String,c:Boolean){ if(c){passed++;println("PASS "+n)} else {failed++;println("FAIL "+n)} }
 fun read(p:String)=String(Files.readAllBytes(Paths.get(p)),Charsets.UTF_8)
 @JvmStatic fun main(a:Array<String?>?){

  fun dataWith(n:Int):StoreData.Data{val d=StoreData.Data();for(i in 1..n){val p=Profile.parse("vless://11111111-1111-1111-1111-11111111111$i@example.com:443#cfg$i");if(p!=null)d.profiles!!.add(p)};d.selectedId="cfg1";return d}
  val healthy=StoreData.encode(dataWith(2)); val empty=StoreData.encode(StoreData.Data())
  check("recover-enc-corrupt-backup",StoreData.chooseRecoveryIndex(listOf(null,null,null,healthy,null))==3)
  check("recover-key-lost-all-enc-snapshot",StoreData.chooseRecoveryIndex(listOf(null,null,null,null,healthy))==4)
  check("recover-plain-corrupt",StoreData.chooseRecoveryIndex(listOf(null,"{bad",null,healthy,null))==3)
  check("empty-never-over-content",StoreData.chooseRecoveryIndex(listOf(empty,null,healthy))==2)
  check("none-healthy-minus1",StoreData.chooseRecoveryIndex(listOf(null,"{bad"))==-1)
  val key=ByteArray(32){it.toByte()}; val wrong=ByteArray(32){(it+9).toByte()}
  val blob=StoreData.snapshotEncrypt(key,healthy)
  check("snapshot-roundtrip-kill-restart",StoreData.snapshotDecrypt(key,blob)==healthy)
  check("snapshot-wrong-key-null",StoreData.snapshotDecrypt(wrong,blob)==null)
  check("readonly-blocks-empty-autosave",StoreData.saveBlockedAfterFailedLoad(true,true,dataWith(2),StoreData.Data()))
  check("readonly-blocks-partial-autofetch",StoreData.saveBlockedAfterFailedLoad(true,true,dataWith(3),dataWith(1)))
  check("readonly-allows-recovered-full",!StoreData.saveBlockedAfterFailedLoad(true,true,dataWith(2),dataWith(2)))
  check("healthy-delete-all-allowed",!StoreData.saveBlockedAfterFailedLoad(false,true,dataWith(2),StoreData.Data()))
  check("firstrun-allowed",!StoreData.saveBlockedAfterFailedLoad(true,false,null,StoreData.Data()))
  val up=StoreData.decode(healthy)
  check("upgrade-preserves",up!=null&&up.profiles!!.size==2)
  val store=read("app/src/main/java/com/ali/icyng/Store.kt")
  check("wiring-snapshot-guard-heal",store.contains("loadSnapshotData")&&store.contains("writeSnapshot")&&store.contains("saveBlockedAfterFailedLoad")&&store.contains("wipe-blocked")&&store.contains("healRecovered")&&store.contains("dataEncCorrupt"))
  check("snapshot-preserved-clear",store.contains("snapKey302"))
  check("commit-setters",!store.contains("putString(\"selected\", id))!!.apply()"))
  val app=read("app/src/main/java/com/ali/icyng/IcyApp.kt")
  check("crash-handler-never-wipes",app.contains("lastCrashAtMs")&&!app.contains(".clear()"))
  check("manifest-icyapp",read("app/src/main/AndroidManifest.xml").contains("android:name=\".IcyApp\""))
  check("no-multiprocess",!read("app/src/main/AndroidManifest.xml").contains("android:process"))
  println("RESULT passed=$passed failed=$failed")
  if(failed>0) kotlin.system.exitProcess(1)
 }
}
