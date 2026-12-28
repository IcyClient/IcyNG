package com.ali.icyng;

import android.app.Activity;
import android.content.Intent;
import android.graphics.ImageFormat;
import android.hardware.Camera;
import android.os.Bundle;
import android.view.Gravity;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.widget.FrameLayout;
import android.widget.TextView;

import java.util.List;

/**
 * Built-in QR scanner (original IcyNG code; ZXing core, Apache-2.0,
 * only for decoding). Opens the camera directly — no external scanner
 * app needed. Camera permission is requested by MainActivity before
 * launch; denial is reported there with a clear message.
 */
public class QrScanActivity extends Activity implements SurfaceHolder.Callback {
    private Camera camera;
    private SurfaceView previewView;
    private volatile boolean decoding = false;
    private volatile boolean finished = false;
    private android.animation.ObjectAnimator scanAnim;
    private android.view.View scanLine;

    @Override
    protected void attachBaseContext(android.content.Context base) {
        try { super.attachBaseContext(L10n.wrap(base)); }
        catch (Throwable e) { super.attachBaseContext(base); }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(0xFF05070D);
        SurfaceView preview = new SurfaceView(this);
        previewView = preview;
        preview.getHolder().addCallback(this);
        root.addView(preview, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT));
        TextView hint = new TextView(this);
        hint.setText(R.string.qr_scan_hint);
        hint.setTextColor(0xFFFFFFFF);
        hint.setTextSize(16);
        hint.setGravity(Gravity.CENTER);
        hint.setPadding(32, 24, 32, 24);
        // Centered scan frame: exactly the decoded area.
        android.view.View frame = new android.view.View(this);
        android.graphics.drawable.GradientDrawable fd =
                new android.graphics.drawable.GradientDrawable();
        fd.setStroke(6, 0xFF00C2A8); fd.setCornerRadius(36);
        frame.setBackground(fd);
        int fsize = (int) (Math.min(
                getResources().getDisplayMetrics().widthPixels,
                getResources().getDisplayMetrics().heightPixels) * 0.72f);
        root.addView(frame, new FrameLayout.LayoutParams(
                fsize, fsize, Gravity.CENTER));
        android.widget.Button gallery = new android.widget.Button(this);
        gallery.setText(R.string.qr_from_gallery);
        FrameLayout.LayoutParams glp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        glp.bottomMargin = 140;
        root.addView(gallery, glp);
        gallery.setOnClickListener(v -> {
            Intent pick = new Intent(Intent.ACTION_PICK);
            pick.setType("image/*");
            startActivityForResult(pick, 91);
        });
        FrameLayout.LayoutParams hlp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM);
        root.addView(hint, hlp);
        // Animated scan line: moves only while the camera preview
        // is really running, and not at all under reduced motion.
        scanLine = new android.view.View(this);
        scanLine.setBackgroundColor(0xFF00C2A8);
        int size = Math.min(getResources().getDisplayMetrics().widthPixels,
                getResources().getDisplayMetrics().heightPixels);
        FrameLayout.LayoutParams slp = new FrameLayout.LayoutParams(
                (int) (size * 0.72f), 6, Gravity.CENTER_HORIZONTAL);
        slp.topMargin = (getResources().getDisplayMetrics().heightPixels - (int)(size*0.72f)) / 2;
        root.addView(scanLine, slp);
        setContentView(root);
    }

    private void startScanLine() {
        stopScanLine();
        float scale = 1f;
        try {
            scale = android.provider.Settings.Global.getFloat(
                    getContentResolver(), android.provider.Settings
                            .Global.ANIMATOR_DURATION_SCALE, 1f);
        } catch (Exception ignored) {}
        if (scale <= 0f || scanLine == null) return; // reduced motion
        int size = Math.min(getResources().getDisplayMetrics().widthPixels,
                getResources().getDisplayMetrics().heightPixels);
        scanAnim = android.animation.ObjectAnimator.ofFloat(
                scanLine, "translationY", 0f, size * 0.52f);
        scanAnim.setDuration(Math.max(1, Math.round(1400 * scale)));
        scanAnim.setRepeatMode(android.animation.ValueAnimator.REVERSE);
        scanAnim.setRepeatCount(android.animation.ValueAnimator.INFINITE);
        scanAnim.setInterpolator(
                new android.view.animation.AccelerateDecelerateInterpolator());
        scanAnim.start();
    }

    private void stopScanLine() {
        if (scanAnim != null) { scanAnim.cancel(); scanAnim = null; }
        if (scanLine != null) scanLine.setTranslationY(0f);
    }

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        if (camera != null) return;
        try {
            camera = Camera.open(mainCameraIndex());
            if (camera == null) { fail(); return; }
            Camera.Parameters params = camera.getParameters();
            List<String> focus = params.getSupportedFocusModes();
            if (focus != null && focus.contains(
                    Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE)) {
                params.setFocusMode(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE);
            }
            params.setPreviewFormat(ImageFormat.NV21);
            // Real aspect ratio (owner: preview was stretched):
            // pick a supported preview size with screen aspect and
            // usable resolution, then size the SurfaceView to cover
            // the screen at that aspect (center-crop, no stretch),
            // in the device's current rotation.
            int sw = getResources().getDisplayMetrics().widthPixels;
            int sh = getResources().getDisplayMetrics().heightPixels;
            int camIndex = mainCameraIndex();
            Camera.CameraInfo info = new Camera.CameraInfo();
            Camera.getCameraInfo(camIndex, info);
            int rotation = getWindowManager().getDefaultDisplay()
                    .getRotation();
            int degrees = rotation == android.view.Surface.ROTATION_90
                    ? 90 : rotation == android.view.Surface.ROTATION_180
                    ? 180 : rotation == android.view.Surface.ROTATION_270
                    ? 270 : 0;
            int displayOrientation = info.facing
                    == Camera.CameraInfo.CAMERA_FACING_FRONT
                    ? (360 - (info.orientation + degrees) % 360) % 360
                    : (info.orientation - degrees + 360) % 360;
            boolean rotated90 = displayOrientation % 180 != 0;
            List<Camera.Size> sizes = params.getSupportedPreviewSizes();
            if (sizes != null && !sizes.isEmpty()) {
                int[][] arr = new int[sizes.size()][2];
                for (int i = 0; i < sizes.size(); i++) {
                    arr[i][0] = sizes.get(i).width;
                    arr[i][1] = sizes.get(i).height;
                }
                int pick = QrDecode.pickPreviewSize(arr, sw, sh);
                if (pick >= 0) {
                    Camera.Size best = sizes.get(pick);
                    params.setPreviewSize(best.width, best.height);
                    int[] cover = QrDecode.coverSize(sw, sh,
                            best.width, best.height, rotated90);
                    previewView.setLayoutParams(
                            new FrameLayout.LayoutParams(
                                    cover[0], cover[1], Gravity.CENTER));
                }
            }
            camera.setParameters(params);
            camera.setDisplayOrientation(displayOrientation);
            camera.setPreviewDisplay(holder);
            camera.setPreviewCallback((data, cam) -> decode(data, cam));
            camera.startPreview();
            startScanLine();
        } catch (Exception e) {
            fail();
        }
    }

    /** Main rear camera via Camera2 focal lengths (avoid ultra-wide
     *  and macro); falls back to first back camera. */
    private int mainCameraIndex() {
        try {
            android.hardware.camera2.CameraManager cm =
                    (android.hardware.camera2.CameraManager)
                    getSystemService(CAMERA_SERVICE);
            java.util.List<Float> focals = new java.util.ArrayList<>();
            java.util.List<Integer> ids = new java.util.ArrayList<>();
            for (String id : cm.getCameraIdList()) {
                android.hardware.camera2.CameraCharacteristics ch =
                        cm.getCameraCharacteristics(id);
                Integer facing = ch.get(android.hardware.camera2
                        .CameraCharacteristics.LENS_FACING);
                if (facing == null || facing != android.hardware.camera2
                        .CameraCharacteristics.LENS_FACING_BACK) continue;
                float[] fl = ch.get(android.hardware.camera2
                        .CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
                focals.add(fl != null && fl.length > 0 ? fl[0] : 0f);
                ids.add(Integer.parseInt(id));
            }
            float[] arr = new float[focals.size()];
            for (int i = 0; i < arr.length; i++) arr[i] = focals.get(i);
            int pick = QrDecode.pickMainCamera(arr);
            if (pick >= 0 && ids.get(pick) < Camera.getNumberOfCameras()) {
                return ids.get(pick);
            }
        } catch (Exception ignored) {}
        for (int i = 0; i < Camera.getNumberOfCameras(); i++) {
            Camera.CameraInfo info = new Camera.CameraInfo();
            Camera.getCameraInfo(i, info);
            if (info.facing == Camera.CameraInfo.CAMERA_FACING_BACK) return i;
        }
        return 0;
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req != 91 || res != RESULT_OK || data == null
                || data.getData() == null) return;
        new Thread(() -> {
            String text = "";
            try (java.io.InputStream in =
                    getContentResolver().openInputStream(data.getData())) {
                // Manual capped read: readAllBytes is API 33+ and
                // minSdk is 24 (it would crash gallery import there).
                java.io.ByteArrayOutputStream bos =
                        new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = in.read(buf)) != -1) {
                    bos.write(buf, 0, n);
                    if (bos.size() > 20 * 1024 * 1024) {
                        throw new Exception("image too large");
                    }
                }
                byte[] bytes = bos.toByteArray();
                android.graphics.BitmapFactory.Options bounds =
                        new android.graphics.BitmapFactory.Options();
                bounds.inJustDecodeBounds = true;
                android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.length, bounds);
                if (bounds.outWidth <= 0 || bounds.outHeight <= 0) throw new Exception("bad image");
                int sample = 1;
                while (bounds.outWidth / sample > 2048
                        || bounds.outHeight / sample > 2048) sample *= 2;
                android.graphics.BitmapFactory.Options opts =
                        new android.graphics.BitmapFactory.Options();
                opts.inSampleSize = sample;
                android.graphics.Bitmap bmp = android.graphics.BitmapFactory
                        .decodeByteArray(bytes, 0, bytes.length, opts);
                if (bmp != null) {
                    int w = bmp.getWidth(), h = bmp.getHeight();
                    int[] px = new int[w * h];
                    bmp.getPixels(px, 0, w, 0, 0, w, h);
                    text = QrDecode.decodePixels(px, w, h);
                }
            } catch (Exception ignored) {}
            String result = text;
            runOnUiThread(() -> {
                if (!result.trim().isEmpty() && !finished) {
                    finished = true;
                    Intent out = new Intent();
                    out.putExtra("SCAN_RESULT", result);
                    setResult(RESULT_OK, out);
                    finish();
                } else {
                    android.widget.Toast.makeText(this,
                            R.string.qr_not_found,
                            android.widget.Toast.LENGTH_LONG).show();
                }
            });
        }).start();
    }

    private void decode(byte[] data, Camera cam) {
        // Decode off the UI thread, dropping frames while one is
        // being decoded: synchronous decode per frame lagged the
        // preview and the scan-line animation.
        if (decoding || finished || data == null) return;
        decoding = true;
        final byte[] frame = data.clone();
        final Camera.Size size;
        try {
            size = cam.getParameters().getPreviewSize();
        } catch (Exception e) {
            decoding = false;
            return;
        }
        new Thread(() -> {
            String text = "";
            try {
                text = QrDecode.decodeCenter(frame, size.width, size.height);
            } catch (Exception ignored) {
                // No QR in this frame; keep scanning.
            }
            decoding = false;
            if (!text.trim().isEmpty() && !finished) {
                finished = true;
                String result = text;
                runOnUiThread(() -> {
                    Intent out = new Intent();
                    out.putExtra("SCAN_RESULT", result);
                    setResult(RESULT_OK, out);
                    finish();
                });
            }
        }, "qr-decode").start();
    }

    private void fail() {
        if (finished) return;
        finished = true;
        setResult(RESULT_CANCELED);
        android.widget.Toast.makeText(this, R.string.qr_camera_failed,
                android.widget.Toast.LENGTH_LONG).show();
        finish();
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int w, int h) {}

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        stopCamera();
    }

    @Override
    protected void onPause() {
        super.onPause();
        stopCamera();
    }

    @Override
    protected void onResume() {
        super.onResume();
        // Returning from the gallery picker: the surface may have
        // survived, so surfaceCreated will not fire again and the
        // preview would stay dead (audit v2.26).
        if (camera == null && previewView != null) {
            SurfaceHolder holder = previewView.getHolder();
            if (holder != null && holder.getSurface() != null
                    && holder.getSurface().isValid()) {
                surfaceCreated(holder);
            }
        }
    }

    private void stopCamera() {
        stopScanLine();
        if (camera != null) {
            try {
                camera.setPreviewCallback(null);
                camera.stopPreview();
            } catch (Exception ignored) {}
            camera.release();
            camera = null;
        }
    }
}
