package com.ali.icyng

import android.app.Activity
import android.content.Intent
import android.graphics.ImageFormat
import android.hardware.Camera
import android.os.Bundle
import android.view.Gravity
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.widget.FrameLayout
import android.widget.TextView

/**
 * Built-in QR scanner (original IcyNG code; ZXing core, Apache-2.0,
 * only for decoding). Opens the camera directly — no external scanner
 * app needed. Camera permission is requested by MainActivity before
 * launch; denial is reported there with a clear message.
 */
open class QrScanActivity : Activity(), SurfaceHolder.Callback {
    private var camera: Camera? = null
    private var previewView: SurfaceView? = null
    private @Volatile var decoding: Boolean = false
    private @Volatile var finished: Boolean = false
    private @Volatile var paused: Boolean = false
    private var scanAnim: android.animation.ObjectAnimator? = null
    private var scanLine: android.view.View? = null
    private @Volatile var coverW: Int = 0
    private @Volatile var coverH: Int = 0
    private @Volatile var displayOrientationDeg: Int = 90
    private var galleryOnlyMode: Boolean = false
    private var pickerOpen: Boolean = false
    private var galleryBusy: Boolean = false
    private var cameraFailShown: Boolean = false
    private var hintView: TextView? = null
    private var frameView: android.view.View? = null
    private var settingsBtn: android.widget.Button? = null
    private var torchBtn: android.widget.Button? = null
    private var torchOn: Boolean = false
    private var galleryAutoOpened: Boolean = false
    private var lastDecodeMs13: Long = 0 // batch8-perf13: throttle frame decode
    /** Exactly one result wins the camera/gallery race
     *  (item 52): both decode paths claim through here. */
    @Synchronized private fun claimFinish(): Boolean {
        if (finished) return false
        finished = true
        return true
    }
    private fun dp(v: Int): Int =
        Math.round(v * resources.displayMetrics.density)
    protected override fun attachBaseContext(base: android.content.Context?) {
        try {
            super.attachBaseContext(L10n.wrap(base))
        } catch (e: Throwable) {
            super.attachBaseContext(base)
        }
    }
    protected override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Entry crash guard (owner v3.03: entering QR crashed
        // and data was gone): permission revoked between the
        // MainActivity check and launch, or any setup failure,
        // must be a clear message + finish, never a crash.
        try {
            // Gallery-only mode (audit v3.04 third pass):
            // without camera permission the gallery path must
            // stay reachable instead of failing closed.
            galleryOnlyMode = intent?.getBooleanExtra(
                "galleryOnly", false) == true
                || intent?.getBooleanExtra(
                    "galleryOnly303", false) == true
                || checkSelfPermission(
                    android.Manifest.permission.CAMERA) !=
                    android.content.pm.PackageManager.PERMISSION_GRANTED
            if (galleryOnlyMode) {
                onCreateGalleryOnly(savedInstanceState)
                return
            }
            onCreateInner(savedInstanceState)
        } catch (e: Throwable) {
            android.util.Log.e("IcyNG-QR", "scanner setup failed", e)
            fail()
        }
    }
    private fun onCreateInner(savedInstanceState: Bundle?) {
        var root: FrameLayout? = FrameLayout(this)
        (root)!!.setBackgroundColor((0xFF05070D).toInt())
        var preview: SurfaceView? = SurfaceView(this)
        (preview)!!.setContentDescription(
            getString(R.string.qr_preview_desc))
        previewView = preview
        ((preview)!!.getHolder())!!.addCallback(this)
        (root)!!.addView(preview, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
        var hint: TextView? = TextView(this)
        hintView = hint
        (hint)!!.setText(R.string.qr_scan_hint)
        (hint)!!.setTextColor((0xFFFFFFFF).toInt())
        (hint)!!.setTextSize((16).toFloat())
        (hint)!!.setGravity(Gravity.CENTER)
        (hint)!!.setPadding(32, 24, 32, 24)
        // Centered scan frame: exactly the decoded area.
        var frame: android.view.View? = android.view.View(this)
        (frame)!!.setContentDescription(
            getString(R.string.qr_scan_hint))
        frameView = frame
        var fd: android.graphics.drawable.GradientDrawable? = android.graphics.drawable.GradientDrawable()
        (fd)!!.setStroke(6, (0xFF00C2A8).toInt())
        (fd)!!.setCornerRadius((36).toFloat())
        (frame)!!.setBackground(fd)
        var fsize: Int = ((Math.min(((getResources())!!.getDisplayMetrics())!!.widthPixels, ((getResources())!!.getDisplayMetrics())!!.heightPixels) * QrDecode.FRAME_FRACTION)).toInt()
        (root)!!.addView(frame, FrameLayout.LayoutParams(fsize, fsize, Gravity.CENTER))
        var gallery: android.widget.Button? = android.widget.Button(this)
        (gallery)!!.setText(R.string.qr_from_gallery)
        (gallery)!!.setContentDescription(
            getString(R.string.qr_from_gallery))
        var glp: FrameLayout.LayoutParams? = FrameLayout.LayoutParams(FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT, (Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL))
        (glp)!!.bottomMargin = dp(72)
        (root)!!.addView(gallery, glp)
        (gallery)!!.setOnClickListener({ v -> run __lam1@{
            // QR from gallery (audit v3.04): the system photo
            // picker / ACTION_PICK grants read access to the
            // one chosen image, so no media permission is
            // needed and a previous denial must never close
            // the gallery path.
            openGalleryPicker()
        } })
        // batch10-14: hint at top, never over gallery at large font
        var hlp: FrameLayout.LayoutParams? = FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.TOP)
        (hlp)!!.topMargin = dp(72)
        (root)!!.addView(hint, hlp)
        // Animated scan line: moves only while the camera preview
        // is really running, and not at all under reduced motion.
        scanLine = android.view.View(this)
        (scanLine)!!.setBackgroundColor((0xFF00C2A8).toInt())
        var size: Int = Math.min(((getResources())!!.getDisplayMetrics())!!.widthPixels, ((getResources())!!.getDisplayMetrics())!!.heightPixels)
        var slp: FrameLayout.LayoutParams? = FrameLayout.LayoutParams(((size * QrDecode.FRAME_FRACTION)).toInt(), 6, Gravity.CENTER_HORIZONTAL)
        (slp)!!.topMargin = (((((getResources())!!.getDisplayMetrics())!!.heightPixels - ((size * QrDecode.FRAME_FRACTION)).toInt())) / 2)
        (root)!!.addView(scanLine, slp)
        root.setOnApplyWindowInsetsListener { v, insets ->
            v.setPadding(0, insets.systemWindowInsetTop, 0,
                insets.systemWindowInsetBottom)
            insets
        }
        // Close affordance (item 11): the QR page must be
        // leavable without the system back gesture.
        var closeBtn: android.widget.Button? = android.widget.Button(this)
        (closeBtn)!!.setText("\u2715")
        (closeBtn)!!.setContentDescription(getString(R.string.qr_close))
        var clp: FrameLayout.LayoutParams? = FrameLayout.LayoutParams(dp(56), dp(56), (Gravity.TOP or Gravity.END))
        (clp)!!.topMargin = dp(16); (clp)!!.marginEnd = dp(16)
        (root)!!.addView(closeBtn, clp)
        // batch9-10: gesture exclusion for close button edge
        try {
            if (android.os.Build.VERSION.SDK_INT >= 29) {
                (closeBtn)!!.post({
                    try {
                        var r10 = android.graphics.Rect()
                        (closeBtn)!!.getHitRect(r10)
                        (closeBtn)!!.setSystemGestureExclusionRects(listOf(r10))
                    } catch (ignored: Throwable) {}
                })
            }
        } catch (ignored: Throwable) {}
        (closeBtn)!!.setOnClickListener({ v -> run __lamClose@{
            if (claimFinish()) {
                setResult(RESULT_CANCELED)
                finish()
            }
        } })
        // Permanent-denial alternative (item 51): system app
        // settings, shown only after a denial that the system
        // will not prompt for again. Gallery stays available.
        settingsBtn = android.widget.Button(this)
        (settingsBtn)!!.setText(R.string.tab_settings)
        (settingsBtn)!!.setVisibility(android.view.View.GONE)
        var setLp: FrameLayout.LayoutParams? = FrameLayout.LayoutParams(FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT, (Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL))
        (setLp)!!.bottomMargin = dp(128)
        (root)!!.addView(settingsBtn, setLp)
        (settingsBtn)!!.setOnClickListener({ v -> run __lamSettings@{
            try {
                var i: Intent? = Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                (i)!!.setData(android.net.Uri.parse("package:" + packageName))
                startActivity(i)
            } catch (e: Exception) {
                android.util.Log.e("IcyNG-QR", "app settings unavailable", e)
            }
        } })
        // Torch + zoom (item 56), shown only when the opened
        // camera actually supports them; tap preview = focus.
        torchBtn = android.widget.Button(this)
        (torchBtn)!!.setText("\uD83D\uDD26")
        (torchBtn)!!.setContentDescription(
            getString(R.string.qr_torch))
        (torchBtn)!!.setVisibility(android.view.View.GONE)
        var tlp: FrameLayout.LayoutParams? = FrameLayout.LayoutParams(dp(56), dp(56), (Gravity.TOP or Gravity.START))
        (tlp)!!.topMargin = dp(16); (tlp)!!.marginStart = dp(16)
        (root)!!.addView(torchBtn, tlp)
        (torchBtn)!!.setOnClickListener({ v -> run __lamTorch@{ toggleTorch() } })
        var zoomOut: android.widget.Button? = android.widget.Button(this)
        (zoomOut)!!.setText("\u2212")
        (zoomOut)!!.setContentDescription(
            getString(R.string.qr_zoom_out))
        var zolp: FrameLayout.LayoutParams? = FrameLayout.LayoutParams(dp(56), dp(56), (Gravity.BOTTOM or Gravity.START))
        (zolp)!!.bottomMargin = dp(72); (zolp)!!.marginStart = dp(16)
        (root)!!.addView(zoomOut, zolp)
        (zoomOut)!!.setOnClickListener({ v -> run __lamZoomOut@{ stepZoom(-1) } })
        var zoomIn: android.widget.Button? = android.widget.Button(this)
        (zoomIn)!!.setText("+")
        (zoomIn)!!.setContentDescription(
            getString(R.string.qr_zoom_in))
        var zilp: FrameLayout.LayoutParams? = FrameLayout.LayoutParams(dp(56), dp(56), (Gravity.BOTTOM or Gravity.END))
        (zilp)!!.bottomMargin = dp(72); (zilp)!!.marginEnd = dp(16)
        (root)!!.addView(zoomIn, zilp)
        (zoomIn)!!.setOnClickListener({ v -> run __lamZoomIn@{ stepZoom(1) } })
        (preview)!!.setOnClickListener({ v -> run __lamFocus@{
            try {
                (camera)!!.autoFocus(null)
            } catch (ignored: Exception) {
            }
        } })
        // Frame resize (item 53): foldable/split-screen window
        // changes must resize the scan frame and line, which
        // were sized once from the initial display metrics.
        (root)!!.addOnLayoutChangeListener({ v, left, top, right, bottom, ol, ot, orr, ob ->
            var wNow: Int = right - left
            var hNow: Int = bottom - top
            if (wNow > 0 && hNow > 0 && (wNow != orr - ol || hNow != ob - ot)) {
                var fNow: Int = (Math.min(wNow, hNow) * QrDecode.FRAME_FRACTION).toInt()
                (frameView)!!.setLayoutParams(FrameLayout.LayoutParams(fNow, fNow, Gravity.CENTER))
                var slpNow: FrameLayout.LayoutParams? = FrameLayout.LayoutParams(fNow, dp(2), Gravity.CENTER_HORIZONTAL)
                (slpNow)!!.topMargin = (hNow - fNow) / 2
                (scanLine)!!.setLayoutParams(slpNow)
            }
        })
        setContentView(root)
    }
    private fun onCreateGalleryOnly(
            savedInstanceState: Bundle?) {
        var root: FrameLayout? = FrameLayout(this)
        (root)!!.setBackgroundColor((0xFF05070D).toInt())
        var hint: TextView? = TextView(this)
        hintView = hint
        (hint)!!.setText(R.string.qr_gallery_only_hint)
        // Persistent on-screen state, not just a toast: the
        // black preview alone reads as a hang. Gallery stays
        // usable below.
        if (checkSelfPermission(android.Manifest.permission.CAMERA) !=
                android.content.pm.PackageManager.PERMISSION_GRANTED) {
            (hintView)!!.setText(R.string.qr_permission_denied)
            (hintView)!!.setVisibility(android.view.View.VISIBLE)
            if (!shouldShowRequestPermissionRationale(android.Manifest.permission.CAMERA)) {
                // Permanent denial: the system will not prompt
                // again, so offer app settings as the way back.
                settingsBtn = android.widget.Button(this)
                (settingsBtn)!!.setText(R.string.tab_settings)
                var setLp: FrameLayout.LayoutParams? = FrameLayout.LayoutParams(FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT, (Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL))
                (setLp)!!.bottomMargin = dp(128)
                (root)!!.addView(settingsBtn, setLp)
                (settingsBtn)!!.setOnClickListener({ v -> run __lamSettings2@{
                    try {
                        var i: Intent? = Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                        (i)!!.setData(android.net.Uri.parse("package:" + packageName))
                        startActivity(i)
                    } catch (e: Exception) {
                        android.util.Log.e("IcyNG-QR", "app settings unavailable", e)
                    }
                } })
            }
        }
        (hint)!!.setTextColor((0xFFFFFFFF).toInt())
        (hint)!!.setTextSize((16).toFloat())
        (hint)!!.setGravity(Gravity.CENTER)
        (hint)!!.setPadding(32, 24, 32, 24)
        (root)!!.addView(hint, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.CENTER))
        var gallery: android.widget.Button? =
            android.widget.Button(this)
        (gallery)!!.setText(R.string.qr_from_gallery)
        (gallery)!!.setContentDescription(
            getString(R.string.qr_from_gallery))
        var glp: FrameLayout.LayoutParams? =
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                (Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL))
        (glp)!!.bottomMargin = dp(72)
        (root)!!.addView(gallery, glp)
        (gallery)!!.setOnClickListener({ v -> openGalleryPicker() })
        // Reaudit 73: gallery-only must be leavable without
        // the system back gesture, like the camera page.
        var closeBtn2: android.widget.Button? =
            android.widget.Button(this)
        (closeBtn2)!!.setText("\u2715")
        (closeBtn2)!!.setContentDescription(
            getString(R.string.qr_close))
        var clp2: FrameLayout.LayoutParams? = FrameLayout.LayoutParams(dp(56), dp(56), (Gravity.TOP or Gravity.END))
        (clp2)!!.topMargin = dp(16); (clp2)!!.marginEnd = dp(16)
        (root)!!.addView(closeBtn2, clp2)
        (closeBtn2)!!.setOnClickListener({ v ->
            if (claimFinish()) {
                setResult(RESULT_CANCELED)
                finish()
            }
        })
        root.setOnApplyWindowInsetsListener { v, insets ->
            v.setPadding(0, insets.systemWindowInsetTop, 0,
                insets.systemWindowInsetBottom)
            insets
        }
        setContentView(root)
        // Launch the picker right away on first entry
        // (denial opens the gallery); after a cancel the
        // button above remains for a retry.
        if (savedInstanceState == null) openGalleryPicker()
    }
    private fun openGalleryPicker() {
        if (pickerOpen || galleryBusy) return
        pickerOpen = true
        galleryBusy = true
        // Camera/gallery race (item 52): preview decode must
        // not compete with the picker; onResume restarts it.
        if (!galleryOnlyMode) {
            try { stopCamera() } catch (ignored: Throwable) { }
        }
        try {
            var pick: Intent? = if (android.os.Build.VERSION.SDK_INT >= 33)
                Intent(android.provider.MediaStore.ACTION_PICK_IMAGES)
                else Intent(Intent.ACTION_PICK)
            (pick)!!.setType("image/*")
            (pick)!!.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            startActivityForResult(pick, 91)
        } catch (e: Exception) {
            // Photo picker missing/disabled on some Android 13+
            // builds: fall back to the classic content picker
            // instead of dead-ending gallery import.
            android.util.Log.e("IcyNG-QR", "photo picker unavailable, falling back", e)
            // Picker fallback (qa v3.03): ACTION_GET_CONTENT
            // exists where ACTION_PICK_IMAGES/PICK do not.
            try {
                var get: Intent? = Intent(Intent.ACTION_GET_CONTENT)
                (get)!!.setType("image/*")
                (get)!!.addCategory(Intent.CATEGORY_OPENABLE)
                (get)!!.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                startActivityForResult(get, 91)
                return
            } catch (ignored: Exception) {
            }
            pickerOpen = false
            galleryBusy = false
            android.util.Log.e("IcyNG-QR", "gallery picker unavailable", e)
            (android.widget.Toast.makeText(this, getString(R.string.qr_not_found) + " (" + e.javaClass.simpleName + ")", android.widget.Toast.LENGTH_LONG))!!.show()
        }
    }
    override fun onRequestPermissionsResult(
        requestCode: Int, permissions: Array<String>,
        grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != 92) return
        // Legacy permission flow (audit v3.04): granted or
        // denied, the picker itself needs no permission, so
        // denial opens the gallery instead of closing it.
        openGalleryPicker()
    }
    private fun startScanLine() {
        stopScanLine()
        var scale: Float = 1f
        try {
            scale = android.provider.Settings.Global.getFloat(getContentResolver(), android.provider.Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
        } catch (ignored: Exception) {
        }
        if (((scale <= 0f) || (scanLine == null))) {
            return
        }
        // reduced motion
        var size: Int = Math.min(((getResources())!!.getDisplayMetrics())!!.widthPixels, ((getResources())!!.getDisplayMetrics())!!.heightPixels)
        scanAnim = android.animation.ObjectAnimator.ofFloat(scanLine, "translationY", 0f, ((size * QrDecode.FRAME_FRACTION) - 6f))
        (scanAnim)!!.setDuration((Math.max(1, Math.round((1400 * scale)))).toLong())
        (scanAnim)!!.setRepeatMode(android.animation.ValueAnimator.REVERSE)
        (scanAnim)!!.setRepeatCount(android.animation.ValueAnimator.INFINITE)
        (scanAnim)!!.setInterpolator(android.view.animation.AccelerateDecelerateInterpolator())
        (scanAnim)!!.start()
    }
    private fun stopScanLine() {
        if ((scanAnim != null)) {
            (scanAnim)!!.cancel()
            scanAnim = null
        }
        if ((scanLine != null)) {
            (scanLine)!!.setTranslationY(0f)
        }
    }
    override fun surfaceCreated(holder: SurfaceHolder) {
        if ((camera != null) || finished || paused
            || isFinishing || isDestroyed) {
            return
        }
        try {
            // Pick once and reuse for open + orientation: picking
            // twice could disagree, and -1 (no back camera) is an
            // explicit failure, never a front-camera fallback.
            var camIndex: Int = mainCameraIndex()
            if ((camIndex < 0)) {
                // No back camera (item 50): gallery must stay
                // reachable, so open it instead of stranding
                // the user on a dead preview.
                android.util.Log.e("IcyNG-QR", "no back camera available for QR scan")
                if (!galleryAutoOpened) {
                    galleryAutoOpened = true
                    openGalleryPicker()
                } else {
                    fail()
                }
                return
            }
            camera = Camera.`open`(camIndex)
            if ((camera == null)) {
                android.util.Log.e("IcyNG-QR", "Camera.open returned null for index " + camIndex)
                fail()
                return
            }
            var params: Camera.Parameters? = (camera)!!.getParameters()
            var focus: MutableList<String?>? = (params)!!.getSupportedFocusModes()
            if (((focus != null) && (focus)!!.contains((Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE)!!))) {
                (params)!!.setFocusMode(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE)
            }
            (params)!!.setPreviewFormat(ImageFormat.NV21)
            // Real aspect ratio (owner: preview was stretched):
            // pick a supported preview size with screen aspect and
            // usable resolution, then size the SurfaceView to cover
            // the screen at that aspect (center-crop, no stretch),
            // in the device's current rotation.
            var sw: Int = ((getResources())!!.getDisplayMetrics())!!.widthPixels
            var sh: Int = ((getResources())!!.getDisplayMetrics())!!.heightPixels
            var info: Camera.CameraInfo? = Camera.CameraInfo()
            Camera.getCameraInfo(camIndex, info)
            var rotation: Int = (if (android.os.Build.VERSION.SDK_INT >= 30) (getDisplay())!!.getRotation() else ((getWindowManager())!!.getDefaultDisplay())!!.getRotation()) // batch9-8: window display
            var degrees: Int = (if ((rotation == android.view.Surface.ROTATION_90)) 90 else (if ((rotation == android.view.Surface.ROTATION_180)) 180 else (if ((rotation == android.view.Surface.ROTATION_270)) 270 else 0)))
            var displayOrientation: Int = (if (((info)!!.facing == Camera.CameraInfo.CAMERA_FACING_FRONT)) (((360 - ((((info)!!.orientation + degrees)) % 360))) % 360) else (((((info)!!.orientation - degrees) + 360)) % 360))
            displayOrientationDeg = displayOrientation
            var rotated90: Boolean = ((displayOrientation % 180) != 0)
            var sizes: MutableList<Camera.Size?>? = (params)!!.getSupportedPreviewSizes()
            if (((sizes != null) && !((sizes)!!.isEmpty()))) {
                var arr: Array<IntArray>? = Array((sizes)!!.size) { IntArray(2) }
                var i____loop2: Int = 0
                __loop2@ while ((i____loop2 < (sizes)!!.size)) {
                    ((arr)!![i____loop2])!![0] = ((sizes)!!.`get`(i____loop2))!!.width
                    ((arr)!![i____loop2])!![1] = ((sizes)!!.`get`(i____loop2))!!.height
                    i____loop2++
                }
                var pick: Int = QrDecode.pickPreviewSize(arr, sw, sh)
                if ((pick >= 0)) {
                    var best: Camera.Size? = (sizes)!!.`get`(pick)
                    (params)!!.setPreviewSize((best)!!.width, (best)!!.height)
                    var cover: IntArray? = QrDecode.coverSize(sw, sh, (best)!!.width, (best)!!.height, rotated90)
                    coverW = (cover)!![0]
                    coverH = (cover)!![1]
                    (previewView)!!.setLayoutParams(FrameLayout.LayoutParams((cover)!![0], (cover)!![1], Gravity.CENTER))
                }
            }
            (camera)!!.setParameters(params)
            (camera)!!.setDisplayOrientation(displayOrientation)
            (camera)!!.setPreviewDisplay(holder)
            (camera)!!.setPreviewCallback({ `data`, cam -> decode(`data`, cam) })
            (camera)!!.startPreview()
            try {
                var flashModes: MutableList<String?>? = (params)!!.getSupportedFlashModes()
                if (flashModes != null && (flashModes)!!.contains(Camera.Parameters.FLASH_MODE_TORCH)) {
                    (torchBtn)!!.setVisibility(android.view.View.VISIBLE)
                }
            } catch (ignored: Exception) {
            }
            startScanLine()
        } catch (e: Throwable) {
            android.util.Log.e("IcyNG-QR", "camera preview failed to start", e)
            stopCamera()
            fail()
        }
    }
    /** Main rear camera: Camera2 focal lengths (avoid ultra-wide
         *  and macro) ranked only for back-facing cameras
         *  (LENS_FACING_BACK) whose opaque Camera2 id verifiably maps
         *  to a legacy back camera — a Camera2 id is never assumed
         *  to be a legacy index (audit f95122aa, see
         *  QrDecode.pickLegacyBackCamera). Falls back to the first
         *  legacy back camera, or -1 when there is none. */
    private fun mainCameraIndex(): Int {
        val legacyCount = Camera.getNumberOfCameras()
        val legacyBack = BooleanArray(legacyCount)
        for (i in 0 until legacyCount) {
            try {
                val info = Camera.CameraInfo()
                Camera.getCameraInfo(i, info)
                legacyBack[i] = info.facing == Camera.CameraInfo.CAMERA_FACING_BACK
            } catch (e: Exception) {
                android.util.Log.w("IcyNG-QR", "legacy camera info failed for index " + i, e)
                legacyBack[i] = false
            }
        }
        var ids: Array<String?>? = null
        var back: BooleanArray? = null
        var focals: FloatArray? = null
        try {
            val cm = getSystemService(CAMERA_SERVICE) as android.hardware.camera2.CameraManager?
            val idList = cm?.cameraIdList
            if (cm != null && idList != null) {
                ids = arrayOfNulls<String>(idList.size)
                back = BooleanArray(idList.size)
                focals = FloatArray(idList.size)
                for (i in idList.indices) {
                    val id = idList[i]
                    ids[i] = id
                    try {
                        val ch = cm.getCameraCharacteristics(id)
                        val facing = ch.get(android.hardware.camera2.CameraCharacteristics.LENS_FACING)
                        back[i] = facing != null &&
                            facing == android.hardware.camera2.CameraCharacteristics.LENS_FACING_BACK
                        val fl = ch.get(android.hardware.camera2.CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS)
                        focals[i] = if (fl != null && fl.isNotEmpty()) fl[0] else 0f
                    } catch (e: Exception) {
                        // One bad camera must not abort the whole
                        // pick: skip it, keep the rest.
                        android.util.Log.w("IcyNG-QR", "camera characteristics failed, skipping one camera", e)
                        back[i] = false
                        focals[i] = 0f
                    }
                }
            }
        } catch (e: Exception) {
            android.util.Log.w("IcyNG-QR", "Camera2 enumeration failed; legacy back fallback", e)
        }
        return QrDecode.pickLegacyBackCamera(ids, back, focals, legacyBack)
    }
    protected override fun onActivityResult(req: Int,  res: Int,  `data`: Intent?) {
        // Null-result guard (qa v3.04): dispatch never crashes.
        try { onActivityResultInner(req, res, `data`) }
        catch (e: Throwable) {
            android.util.Log.e("IcyNG-QR", "gallery result failed", e)
        }
    }
    private fun onActivityResultInner(req: Int, res: Int, `data`: Intent?) {
        super.onActivityResult(req, res, `data`)
        if ((req != 91)) {
            return
        }
        pickerOpen = false
        galleryBusy = false
        if ((res != RESULT_OK)) {
            // User backed out of the picker: logged, but no error
            // toast for a deliberate cancel.
            android.util.Log.w("IcyNG-QR", "gallery QR import cancelled, result=" + res)
            return
        }
        if (((`data` == null) || ((`data`)!!.getData() == null))) {
            // RESULT_OK with no image is a real failure, not a
            // silent no-op (audit f95122aa).
            android.util.Log.e("IcyNG-QR", "gallery QR import returned OK with no image")
            (android.widget.Toast.makeText(this, getString(R.string.qr_not_found) + " (no image)", android.widget.Toast.LENGTH_LONG))!!.show()
            return
        }
        val uri = (`data`)!!.getData()!!
        Thread({
            var text: String? = ""
            var error: String? = null
            try {
                // qa vc31100: bounds-first dropped the old 20MB
                // cap; restore it via descriptor length when known.
                // (Final tree keeps the capped read below for
                // region-tile decode of panorama images.)
                try {
                    val afd = (getContentResolver())!!.openAssetFileDescriptor(uri, "r")
                    val len = afd?.length ?: -1L
                    afd?.close()
                    if (len > 20L * 1024 * 1024) throw IllegalStateException("image too large")
                } catch (e: IllegalStateException) { throw e } catch (ignored: Throwable) { }
                val input = (getContentResolver())!!.openInputStream(uri)
                    ?: throw IllegalStateException("empty stream")
                input.use {
                    // Manual capped read: readAllBytes is API 33+ and
                    // minSdk is 24 (it would crash gallery import there).
                    val bos = java.io.ByteArrayOutputStream()
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = it.read(buf)
                        if (n == -1) {
                            break
                        }
                        bos.write(buf, 0, n)
                        if (bos.size() > 20 * 1024 * 1024) {
                            throw IllegalStateException("image too large")
                        }
                    }
                    val bytes = bos.toByteArray()
                    val bounds = android.graphics.BitmapFactory.Options()
                    bounds.inJustDecodeBounds = true
                    android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
                    if (!QrDecode.galleryDimsOk(bounds.outWidth, bounds.outHeight)) {
                        throw IllegalStateException("bad image")
                    }
                    // Pixel cap + short-side floor (audit
                    // v3.04 third pass): the old 2048-per-side
                    // sampling crushed a stretched/panorama
                    // image's short side (and its QR) away.
                    var sample = sampleSizeForQr(
                        bounds.outWidth, bounds.outHeight)
                    // Panorama: sampled whole frame would
                    // still exceed the pixel cap (short side
                    // floor) — decode overlapping square
                    // region tiles straight from the bytes.
                    val sampledPixels =
                        (bounds.outWidth / sample).toLong() *
                        (bounds.outHeight / sample).toLong()
                    if (sampledPixels > 8L * 1024 * 1024) {
                        text = decodeRegionTiles(bytes,
                            bounds.outWidth, bounds.outHeight)
                        if (!text.isNullOrBlank()) {
                            return@use
                        }
                    }
                    // Coarse to fine (gallerySampleSteps): a
                    // small QR in a large image must not be
                    // downsampled away in one shot. Finer steps
                    // stay inside the same 8MP pixel bound.
                    var sampleSteps = ArrayList<Int>()
                    sampleSteps.add(sample)
                    for (s in QrDecode.gallerySampleSteps(
                            bounds.outWidth, bounds.outHeight)) {
                        if (s < sample && !sampleSteps.contains(s)
                            && (bounds.outWidth / s).toLong() *
                                (bounds.outHeight / s).toLong() <=
                                8L * 1024 * 1024) {
                            sampleSteps.add(s)
                        }
                    }
                    for (stepSample in sampleSteps) {
                        val opts = android.graphics.BitmapFactory.Options()
                        opts.inSampleSize = stepSample
                        var bmp = android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
                            ?: throw IllegalStateException("decode failed")
                        // EXIF orientation (audit v3.04): gallery
                        // photos are often stored rotated; decoding
                        // the raw pixels missed those QR codes.
                        bmp = applyExifRotation(bytes, bmp)
                        try {
                            text = decodeBitmapAttempts(bmp)
                        } finally {
                            bmp.recycle()
                        }
                        if (!text.isNullOrBlank()) break
                    }
                    // Coarse to fine (ag fz): if the capped
                    // sample missed a small QR, retry finer
                    // gallery steps (still pixel-bounded, EXIF
                    // applied) before giving up.
                    if (text.isNullOrBlank()) {
                        for (finer in QrDecode.gallerySampleSteps(
                                bounds.outWidth, bounds.outHeight)) {
                            if (finer >= sample) continue
                            val finerPixels =
                                (bounds.outWidth / finer).toLong() *
                                (bounds.outHeight / finer).toLong()
                            if (finerPixels > 8L * 1024 * 1024) continue
                            val finerOpts =
                                android.graphics.BitmapFactory.Options()
                            finerOpts.inSampleSize = finer
                            var finerBmp = android.graphics.BitmapFactory
                                .decodeByteArray(bytes, 0, bytes.size,
                                    finerOpts) ?: break
                            finerBmp = applyExifRotation(bytes, finerBmp)
                            try {
                                text = decodeBitmapAttempts(finerBmp)
                            } finally {
                                finerBmp.recycle()
                            }
                            if (!text.isNullOrBlank()) break
                        }
                    }
                }
            } catch (e: Throwable) {
                // Explicit failure (audit f95122aa): logged with the
                // cause and shown to the user below, never folded
                // into a silent "not found". Only our own fixed
                // messages are shown; other exceptions show just
                // their class so no URI/path leaks into the toast.
                android.util.Log.e("IcyNG-QR", "gallery QR import failed", e)
                error = if (e is IllegalStateException && !e.message.isNullOrBlank()) {
                    e.message
                } else {
                    e.javaClass.simpleName
                }
            }
            val result: String? = text
            val failure: String? = error
            runOnUiThread({
                galleryBusy = false
                if (isFinishing() || isDestroyed()) {
                    android.util.Log.w("IcyNG-QR", "gallery QR result dropped: activity finishing")
                } else if (finished) {
                    android.util.Log.w("IcyNG-QR", "gallery QR result dropped: scanner already finished")
                } else if (!result.isNullOrBlank() && claimFinish()) {
                    val out = Intent()
                    out.putExtra("SCAN_RESULT", result)
                    setResult(RESULT_OK, out)
                    finish()
                } else if (failure != null) {
                    (android.widget.Toast.makeText(this, getString(R.string.qr_not_found) + " (" + failure + ")", android.widget.Toast.LENGTH_LONG))!!.show()
                } else {
                    android.util.Log.w("IcyNG-QR", "no QR code found in gallery image")
                    (android.widget.Toast.makeText(this, R.string.qr_not_found, android.widget.Toast.LENGTH_LONG))!!.show()
                }
            })
        }, "qr-gallery").start()
    }
    /** Rotate per EXIF orientation tag; unchanged on any
     *  failure or when already upright. Caller owns result. */
    private fun applyExifRotation(bytes: ByteArray,
            bmp: android.graphics.Bitmap): android.graphics.Bitmap {
        try {
            val exif = android.media.ExifInterface(
                java.io.ByteArrayInputStream(bytes))
            val orient = exif.getAttributeInt(
                android.media.ExifInterface.TAG_ORIENTATION,
                android.media.ExifInterface.ORIENTATION_NORMAL)
            val deg = when (orient) {
                android.media.ExifInterface.ORIENTATION_TRANSPOSE -> 90f
                android.media.ExifInterface.ORIENTATION_TRANSVERSE -> 270f
                else -> QrDecode.exifRotationDegrees(orient).toFloat()
            }
            val flipX = orient ==
                android.media.ExifInterface.ORIENTATION_FLIP_HORIZONTAL
                || orient ==
                android.media.ExifInterface.ORIENTATION_TRANSPOSE
                || orient ==
                android.media.ExifInterface.ORIENTATION_TRANSVERSE
            val flipY = orient ==
                android.media.ExifInterface.ORIENTATION_FLIP_VERTICAL
            if (deg == 0f && !flipX && !flipY) return bmp
            val m = android.graphics.Matrix()
            if (deg != 0f) m.postRotate(deg)
            if (flipX || flipY) m.postScale(
                if (flipX) -1f else 1f, if (flipY) -1f else 1f)
            val out = android.graphics.Bitmap.createBitmap(
                bmp, 0, 0, bmp.width, bmp.height, m, true)
            if (out !== bmp) bmp.recycle()
            return out
        } catch (ignored: Throwable) {
            return bmp
        }
    }
    /** Decode attempts (audit v3.04): all 4 rotations at full
     *  and half scale — EXIF may be absent/wrong and dense QR
     *  codes sometimes decode better downscaled. */
    private fun decodeBitmapAttempts(bmp: android.graphics.Bitmap): String {
        var cur: android.graphics.Bitmap = bmp
        var owned: android.graphics.Bitmap? = null
        try {
            for (turn in 0..3) {
                for (scale in floatArrayOf(1f, 0.5f)) {
                    var attempt: android.graphics.Bitmap = cur
                    var attemptOwned: android.graphics.Bitmap? = null
                    if (scale != 1f && cur.width > 64 && cur.height > 64) {
                        attemptOwned = android.graphics.Bitmap
                            .createScaledBitmap(cur,
                                Math.max(1, (cur.width * scale).toInt()),
                                Math.max(1, (cur.height * scale).toInt()),
                                true)
                        attempt = attemptOwned
                    }
                    try {
                        val w = attempt.width
                        val h = attempt.height
                        val px = IntArray(w * h)
                        attempt.getPixels(px, 0, w, 0, 0, w, h)
                        val text = QrDecode.decodePixels(px, w, h)
                        if (!text.isNullOrBlank()) return text
                    } finally {
                        attemptOwned?.recycle()
                    }
                }
                if (turn < 3) {
                    val m = android.graphics.Matrix()
                    m.postRotate(90f)
                    val next = android.graphics.Bitmap.createBitmap(
                        cur, 0, 0, cur.width, cur.height, m, true)
                    owned?.recycle()
                    owned = if (next === bmp) null else next
                    cur = next
                }
            }
            // Overlapping square tiles (audit v3.04 third
            // pass): a QR in a stretched/panorama image
            // survives in a short-side square crop even when
            // the whole frame is too wide to decode.
            val tileText = decodeTileAttempts(bmp)
            if (tileText.isNotBlank()) return tileText
            return ""
        } finally {
            owned?.recycle()
        }
    }
    private fun decodeRegionTiles(bytes: ByteArray,
            w: Int, h: Int): String {
        try {
            val exif = android.media.ExifInterface(
                java.io.ByteArrayInputStream(bytes))
            val orient = exif.getAttributeInt(
                android.media.ExifInterface.TAG_ORIENTATION,
                android.media.ExifInterface.ORIENTATION_NORMAL)
            if (orient !=
                android.media.ExifInterface.ORIENTATION_NORMAL
                && orient !=
                android.media.ExifInterface.ORIENTATION_UNDEFINED) {
                return ""
            }
            // BitmapRegionDecoder.create(byte[]) does not exist
            // (only FileDescriptor/InputStream overloads, API 31);
            // newInstance(byte[]) is the byte-array path and its
            // null result is handled explicitly here.
            @Suppress("DEPRECATION")
            val decoder = android.graphics.BitmapRegionDecoder
                .newInstance(bytes, 0, bytes.size, false)
                ?: return ""
            try {
                val side = Math.min(w, h)
                val step = Math.max(1, side / 2)
                val opts = android.graphics.BitmapFactory.Options()
                opts.inSampleSize = sampleSizeForQr(side, side)
                var x = 0
                while (true) {
                    var y = 0
                    while (true) {
                        val rect = android.graphics.Rect(
                            x, y, x + side, y + side)
                        val tile = decoder.decodeRegion(rect, opts)
                        if (tile != null) {
                            try {
                                val px = IntArray(
                                    tile.width * tile.height)
                                tile.getPixels(px, 0, tile.width,
                                    0, 0, tile.width, tile.height)
                                val text = QrDecode.decodePixels(
                                    px, tile.width, tile.height)
                                if (!text.isNullOrBlank()) {
                                    return text
                                }
                            } finally {
                                tile.recycle()
                            }
                        }
                        if (y + side >= h) break
                        y = Math.min(y + step, h - side)
                    }
                    if (x + side >= w) break
                    x = Math.min(x + step, w - side)
                }
            } finally {
                decoder.recycle()
            }
        } catch (ignored: Throwable) {
        }
        return ""
    }
    private fun decodeTileAttempts(
            bmp: android.graphics.Bitmap): String {
        val side = Math.min(bmp.width, bmp.height)
        if (side < 64) return ""
        val step = Math.max(1, side / 2)
        val xs = ArrayList<Int>()
        val ys = ArrayList<Int>()
        var x = 0
        while (x + side <= bmp.width) { xs.add(x); x += step }
        if (xs.isEmpty() || xs.last() != bmp.width - side) {
            xs.add(bmp.width - side)
        }
        var y = 0
        while (y + side <= bmp.height) { ys.add(y); y += step }
        if (ys.isEmpty() || ys.last() != bmp.height - side) {
            ys.add(bmp.height - side)
        }
        for (ty in ys) for (tx in xs) {
            if (tx == 0 && ty == 0
                && side == bmp.width && side == bmp.height) {
                continue
            }
            val px = IntArray(side * side)
            bmp.getPixels(px, 0, side, tx, ty, side, side)
            val text = QrDecode.decodePixels(px, side, side)
            if (!text.isNullOrBlank()) return text
        }
        return ""
    }
    private fun decode(`data`: ByteArray?, cam: Camera?) {
        // Decode off the UI thread, dropping frames while one is
        // being decoded: synchronous decode per frame lagged the
        // preview and the scan-line animation.
        if (((decoding || finished) || (`data` == null))) {
            return
        }
        decoding = true
        val frame: ByteArray? = (`data`)!!.clone()
        var size: Camera.Size? = null
        try {
            size = ((cam)!!.getParameters())!!.getPreviewSize()
        } catch (e: Exception) {
            decoding = false
            return
        }
        Thread({ run __lam11@{
            var text: String? = ""
            try {
                // Orientation-aware decode (audit v3.02):
                // QrDecode always rotates the frame 90 CW, which
                // is only right for a portrait phone. Pre-rotate
                // by (displayOrientation - 90) so the net
                // rotation equals the real display orientation
                // (landscape tablets, 180/270 sensors included);
                // the frame-rect mapping then uses the correct
                // rotated dimensions.
                var pre: Int = preRotationDeg(displayOrientationDeg)
                var oriented: ByteArray? = rotateFrame(frame, (size)!!.width, (size)!!.height, pre)
                var ow: Int = if (pre % 180 == 0) (size)!!.width else (size)!!.height
                var oh: Int = if (pre % 180 == 0) (size)!!.height else (size)!!.width
                text = (if ((coverW > 0)) QrDecode.decodeFrameRect(oriented, ow, oh, ((getResources())!!.getDisplayMetrics())!!.widthPixels, ((getResources())!!.getDisplayMetrics())!!.heightPixels, coverW, coverH) else QrDecode.decodeCenter(oriented, ow, oh))
            } catch (ignored: Throwable) {
                // A decode-thread failure must never kill the
                // process (uncaught thread exception = crash).
                text = ""
            } finally {
                // Error (OOM) must not stick decoding=true.
                decoding = false
            }
            // Claim exactly once (vc30700): two frame threads
            // could both pass !finished and double-import.
            if (!text.isNullOrBlank() && claimFinish()) {
                var result: String? = text
                runOnUiThread({ run __lam12@{
                    var `out`: Intent? = Intent()
                    (`out`)!!.putExtra("SCAN_RESULT", (result)!!)
                    setResult(RESULT_OK, `out`)
                    finish()
                } })
            }
        } }, "qr-decode").start()
    }
    private fun toggleTorch() {
        try {
            var cam: Camera? = camera ?: return
            var params: Camera.Parameters? = (cam)!!.getParameters()
            var modes: MutableList<String?>? = (params)!!.getSupportedFlashModes()
            if (modes == null || !(modes)!!.contains(Camera.Parameters.FLASH_MODE_TORCH)) return
            torchOn = !torchOn
            (params)!!.setFlashMode(if (torchOn) Camera.Parameters.FLASH_MODE_TORCH else Camera.Parameters.FLASH_MODE_OFF)
            (cam)!!.setParameters(params)
        } catch (e: Exception) {
            android.util.Log.e("IcyNG-QR", "torch toggle failed", e)
        }
    }
    private fun stepZoom(dir: Int) {
        try {
            var cam: Camera? = camera ?: return
            var params: Camera.Parameters? = (cam)!!.getParameters()
            if (!(params)!!.isZoomSupported()) return
            var z: Int = Math.max(0, Math.min((params)!!.getMaxZoom(), (params)!!.getZoom() + dir * Math.max(1, (params)!!.getMaxZoom() / 10)))
            (params)!!.setZoom(z)
            (cam)!!.setParameters(params)
        } catch (e: Exception) {
            android.util.Log.e("IcyNG-QR", "zoom failed", e)
        }
    }
    private fun fail() {
        if (finished || cameraFailShown) {
            return
        }
        cameraFailShown = true
        finished = true
        try {
            setResult(RESULT_CANCELED)
        try {
            (hintView)!!.setText(R.string.qr_camera_failed)
            (hintView)!!.setVisibility(android.view.View.VISIBLE)
        } catch (ignored: Throwable) {
        }
            (android.widget.Toast.makeText(this, R.string.qr_camera_failed, android.widget.Toast.LENGTH_LONG))!!.show()
        } catch (ignored: Throwable) {
        }
        try {
            if (!isFinishing && !isDestroyed) finish()
        } catch (ignored: Throwable) {
        }
    }
    override fun surfaceChanged(holder: SurfaceHolder,  format: Int,  w: Int,  h: Int) {
    }
    override fun surfaceDestroyed(holder: SurfaceHolder) {
        stopCamera()
    }
    protected override fun onPause() {
        super.onPause()
        paused = true
        stopCamera()
    }
    protected override fun onDestroy() {
        finished = true
        stopCamera()
        super.onDestroy()
    }
    protected override fun onResume() {
        super.onResume()
        paused = false
        // Returning from the gallery picker: the surface may have
        // survived, so surfaceCreated will not fire again and the
        // preview would stay dead (audit v2.26).
        if ((!(galleryOnlyMode) && (camera == null) && (previewView != null) && !finished
                && !isFinishing && !isDestroyed)) {
            var holder: SurfaceHolder? = (previewView)!!.getHolder()
            if ((((holder != null) && ((holder)!!.getSurface() != null)) && ((holder)!!.getSurface())!!.isValid())) {
                surfaceCreated(holder)
            }
        }
    }
    companion object {
        /** Gallery sampling (audit v3.04 third pass): cap
         *  total pixels at ~4MP but never sample the short
         *  side below 512px — tiles handle the long side. */
        internal @JvmStatic fun sampleSizeForQr(
                w: Int, h: Int): Int =
            QrDecode.sampleSizeForQr(w, h)
        /** Pre-rotation so QrDecode's fixed +90 CW nets to the
             *  real display orientation. */
        internal @JvmStatic fun preRotationDeg(displayOrientationDeg: Int): Int {
            var d: Int = ((displayOrientationDeg % 360) + 360) % 360
            return ((d - 90) % 360 + 360) % 360
        }
        internal @JvmStatic fun rotateFrame(data: ByteArray?, width: Int, height: Int, degrees: Int): ByteArray? {
            var out: ByteArray? = data
            var w: Int = width
            var h: Int = height
            var turns: Int = (((degrees % 360) + 360) % 360) / 90
            var i: Int = 0
            while (i < turns) {
                out = QrDecode.rotate90(out, w, h)
                var tmp: Int = w; w = h; h = tmp
                i++
            }
            return out
        }
    }
    private fun stopCamera() {
            coverW = 0; coverH = 0
        try { stopScanLine() } catch (ignored: Throwable) { }
        var cam: Camera? = camera
        camera = null
        if ((cam != null)) {
            try {
                (cam)!!.setPreviewCallback(null)
                (cam)!!.stopPreview()
            } catch (ignored: Throwable) {
            }
            try {
                (cam)!!.release()
            } catch (ignored: Throwable) {
                // Double/error release must not crash onPause.
            }
        }
    }
}
