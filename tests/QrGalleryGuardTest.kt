package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** QR page + camera/gallery guards (items 11, 50-56 slice):
 *  EXIF rotation, coarse-to-fine gallery sampling, photo
 *  picker fallback, persistent permission/camera-failure
 *  state instead of a black screen. */
object QrGalleryGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        check("exif-rotation-degrees",
            QrDecode.exifRotationDegrees(6) == 90
                && QrDecode.exifRotationDegrees(3) == 180
                && QrDecode.exifRotationDegrees(8) == 270
                && QrDecode.exifRotationDegrees(1) == 0
                && QrDecode.exifRotationDegrees(0) == 0
                && QrDecode.exifRotationDegrees(-1) == 0)

        check("gallery-sample-small",
            QrDecode.gallerySampleSteps(800, 600).contentEquals(intArrayOf(1)))
        check("gallery-sample-screenshot",
            QrDecode.gallerySampleSteps(4000, 3000).contentEquals(intArrayOf(2, 1)))
        check("gallery-sample-huge-bounded",
            QrDecode.gallerySampleSteps(8000, 8000).contentEquals(intArrayOf(4, 2)))
        check("gallery-sample-invalid",
            QrDecode.gallerySampleSteps(0, 0).contentEquals(intArrayOf(1))
                && QrDecode.gallerySampleSteps(-5, 100).contentEquals(intArrayOf(1)))

        val scan = read("app/src/main/java/com/ali/icyng/QrScanActivity.kt")
        check("photo-picker-fallback",
            scan.contains("photo picker unavailable, falling back")
                && scan.contains("ACTION_GET_CONTENT"))
        check("exif-applied-in-gallery",
            scan.contains("ExifInterface")
                && scan.contains("exifRotationDegrees"))
        check("gallery-coarse-to-fine",
            scan.contains("gallerySampleSteps"))
        check("permission-denied-persistent-hint",
            scan.contains("hintView") && scan.contains("qr_permission_denied"))
        check("camera-fail-persistent-hint",
            scan.contains("qr_camera_failed"))

        check("gallery-dims-ok",
            QrDecode.galleryDimsOk(4000, 3000)
                && !QrDecode.galleryDimsOk(0, 100)
                && !QrDecode.galleryDimsOk(100000, 100000)
                && !QrDecode.galleryDimsOk(20000, 20000)
                && !QrDecode.galleryDimsOk(-1, -1))
        check("qr-close-button", scan.contains("claimFinish()")
            && scan.contains("RESULT_CANCELED"))
        check("no-back-camera-gallery",
            scan.contains("galleryAutoOpened"))
        check("permanent-denial-settings",
            scan.contains("shouldShowRequestPermissionRationale")
                && scan.contains("ACTION_APPLICATION_DETAILS_SETTINGS"))
        check("camera-gallery-race-claim",
            scan.contains("@Synchronized private fun claimFinish"))
        check("frame-resize-listener",
            scan.contains("addOnLayoutChangeListener"))
        check("torch-focus-zoom",
            scan.contains("FLASH_MODE_TORCH")
                && scan.contains("autoFocus")
                && scan.contains("isZoomSupported"))

        println("QrGalleryGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
