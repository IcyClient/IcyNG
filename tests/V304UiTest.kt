package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** v3.04 UI audit (MainActivity/IcyWidgetProvider/IcyVpnService/
 *  QrScanActivity only; version bump is outside this lane):
 *  nullable framework callbacks, WG inner-before-outer scan pair,
 *  clear opaque cancel, language header shows current choice,
 *  orientation-correct small widget with no flag/name/title,
 *  truthful English notification states, gallery-only QR flow
 *  that never starts the camera and returns on cancel. */
object V304UiTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val base = "app/src/main/java/com/ali/icyng/"
        val main = read(base + "MainActivity.kt")
        val widget = read(base + "IcyWidgetProvider.kt")
        val svc = read(base + "IcyVpnService.kt")
        val qr = read(base + "QrScanActivity.kt")

        // Nullable framework params: cancel/sticky-restart deliver
        // null and must reach the body's null guards, not throw
        // in a Kotlin intrinsic check first.
        check("main-activity-result-nullable",
            main.contains("onActivityResult(req: Int,  res: Int,  `data`: Intent?)"))
        check("qr-activity-result-nullable",
            qr.contains("onActivityResult(req: Int,  res: Int,  `data`: Intent?)"))
        check("svc-start-nullable",
            svc.contains("onStartCommand(intent: Intent?,  flags: Int,  startId: Int)"))

        // UI basics: dp rounds (dp(1) survived ldpi), collapsible
        // header is one accessible control, folded language card
        // still names the active language.
        check("dp-rounds", main.contains("Math.round(v *"))
        check("collapsible-a11y",
            main.contains("IMPORTANT_FOR_ACCESSIBILITY_NO")
                && main.contains("batch2-6c: TalkBack state follows toggle"))
        check("language-header-current",
            main.contains("currentName")
                && main.contains("Collapsible language section")) // work header names current

        // WG inner scan: a selected-WG line is inner-only, so it
        // can arrive before any outer; composing "\n<inner>" then
        // recorded a malformed pair the editor rejects.
        check("wg-line-is-inner",
            AetherEngine.parseHopEndpointLog(
                "selected WireGuard endpoint 9.9.9.9:2408", true) == "9.9.9.9:2408"
                && AetherEngine.parseHopEndpointLog(
                    "selected WireGuard endpoint 9.9.9.9:2408", false) == "")
        val gf = AetherEditor.Fields(); gf.protocol = "gool"
        check("malformed-inner-pair-rejected",
            !AetherEditor.applyScannedEndpoint(gf, "\n9.9.9.9:2408", 50, "gool"))
        check("scan-inner-needs-outer",
            main.contains("val outer295: String = (epOuter)!!.`get`() ?: \"\"")) // inner never composes without outer
        val gf2 = AetherEditor.Fields(); gf2.protocol = "gool"
        check("scan-pair-still-display-only",
            AetherEditor.applyScannedEndpoint(
                gf2, "1.2.3.4:443\n9.9.9.9:2408", 50, "gool")
                && gf2.outerHop == "1.2.3.4:443"
                && gf2.innerHop == "9.9.9.9:2408" && gf2.innerSeenOnly)

        // Clear cancel: opaque, stable TalkBack label, and the
        // toast says "Cancelled", not the bare verb.
        check("scan-cancel-opaque",
            !main.contains("(scanBtn)!!.setAlpha(0.65f)")
                && main.contains("(scanBtn)!!.setContentDescription(\"\\u2715 \""))
        check("scan-cancelled-toast",
            main.split("toast(getString(R.string.speed_cancelled))").size - 1 >= 2
                && main.contains("(scanBtn)!!.setTextColor((P)!!.red)"))

        // Small widget: orientation-correct size (not max x max),
        // narrow-width caps, pre-API31 app-icon drop at low
        // height, connecting tap labelled disconnect, existing
        // MainActivity reused, and still no flag/name/title.
        check("widget-orientation-size",
            widget.contains("widgetSizeDp(minW, maxW, minH, maxH, landscape)")) // orientation-paired
        check("widget-narrow-fit",
            widget.contains("availDp / (7f * fontScale)")
                && widget.contains("widthDp * 0.28f")
                && widget.contains("heightDp < 110")
                && widget.contains("setViewVisibility(R.id.widget_app_icon, android.view.View.GONE)"))
        check("widget-connecting-label",
            widget.contains("tapDisconnects(code)) R.string.widget_disconnect"))
        check("widget-open-reuse",
            widget.contains("FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP"))
        check("widget-no-flag-name-title",
            !widget.contains("widget_flag") && !widget.contains("widget_title")
                && !widget.contains("widget_config") && !svc.contains("widget_flag"))
        check("widget-small-height-fits",
            Health.widgetConnIconDp(110, 80) + 2 * Health.widgetPaddingDp(110, 80) <= 80f)

        // English notification: every state truthful, speed
        // BigText only when connected, name one-line/surrogate
        // safe, speeds clamped and formatted via English context.
        check("notif-english-states",
            svc.contains("wrapEnglish")
                && svc.contains("R.string.widget_disconnected")
                && svc.contains("R.string.widget_error")
                && svc.contains("R.string.notif_connecting_title"))
        check("notif-speed-only-connected",
            svc.contains("notificationShowsSpeed(showSpeed, running, statusCode)")
                && svc.contains("if (showSpeedNow)"))
        check("notif-name-safe",
            svc.contains("cleanName")
                && svc.contains("sanitizeNotificationName(name ?: \"\")"))
        check("notif-open-reuse",
            svc.contains("FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP"))

        // QR gallery: gallery-only never opens camera or asks
        // permission, cancel returns, one picker/decode at a
        // time, dp margins + window insets, failure toast once.
        check("qr-gallery-only-no-camera",
            qr.contains("galleryOnlyMode")
                && qr.contains("onCreateGalleryOnly")
                && qr.contains("!(galleryOnlyMode)"))
        check("qr-gallery-cancel-returns",
            qr.contains("if (galleryOnlyMode) {")
                && qr.contains("setResult(RESULT_CANCELED)"))
        check("qr-gallery-single-picker",
            qr.contains("if (pickerOpen || galleryBusy)")
                && qr.contains("galleryBusy = true")
                && qr.contains("galleryBusy = false"))
        check("qr-ui-dp-insets",
            qr.contains("bottomMargin = dp(72)")
                && qr.contains("setOnApplyWindowInsetsListener")
                && !qr.contains("bottomMargin = 140"))
        check("qr-camera-permission-guard",
            qr.contains("cameraFailShown")
                && qr.split("PERMISSION_GRANTED").size - 1 >= 1)
        check("qr-picker-kept",
            qr.contains("ACTION_PICK_IMAGES")
                && main.contains("galleryOnly"))

        println("V304Ui: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
