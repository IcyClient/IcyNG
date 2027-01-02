package com.ali.icyng

/**
 * Non-exported receiver for widget toggle action. Split from
 * IcyWidgetProvider (which must be exported for APPWIDGET_UPDATE) so
 * other apps cannot toggle the VPN by sending these broadcasts.
 * PendingIntents created by our own widget still reach it.
 */
open class IcyWidgetActionReceiver : IcyWidgetProvider() {
    protected override fun toggleEnabled(): Boolean {
        return true
    }
}
