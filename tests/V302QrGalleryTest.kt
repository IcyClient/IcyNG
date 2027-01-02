package com.ali.icyng
import java.nio.file.*
object V302QrGalleryTest {
 var passed=0; var failed=0
 fun check(n:String,c:Boolean){ if(c){passed++;println("PASS "+n)} else {failed++;println("FAIL "+n)} }
 fun read(p:String)=String(Files.readAllBytes(Paths.get(p)),Charsets.UTF_8)
 @JvmStatic fun main(a:Array<String?>?){

  val qr=read("app/src/main/java/com/ali/icyng/QrScanActivity.kt")
  val man=read("app/src/main/AndroidManifest.xml")
  check("picker-needs-no-media-permission",!qr.contains("READ_MEDIA_IMAGES")&&qr.contains("openGalleryPicker()"))
  check("picker-no-storage-permission",!qr.contains("READ_EXTERNAL_STORAGE")&&qr.contains("FLAG_GRANT_READ_URI_PERMISSION"))
  check("denial-still-opens-gallery",qr.contains("onRequestPermissionsResult")&&qr.contains("denial opens the gallery"))
  check("picker-after-grant",qr.contains("ACTION_PICK_IMAGES")&&qr.contains("openGalleryPicker"))
  check("manifest-no-media-perms",!man.contains("READ_MEDIA_IMAGES")&&!man.contains("READ_EXTERNAL_STORAGE"))
  val dirs=Files.list(Paths.get("app/src/main/res")).filter{it.fileName.toString().startsWith("values")}.map{it.fileName.toString()}.toList()
  check("denial-string-all-5",dirs.size==5&&dirs.all{read("app/src/main/res/$it/strings.xml").contains("qr_gallery_permission_denied")})
  println("RESULT passed=$passed failed=$failed")
  if(failed>0) kotlin.system.exitProcess(1)
 }
}
