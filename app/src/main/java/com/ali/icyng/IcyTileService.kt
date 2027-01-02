package com.ali.icyng

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * Quick Settings tile: real state from IcyVpnService, tap toggles the
 * selected profile (opens the app first when VPN consent is missing).
 */
open class IcyTileService : TileService() {
    protected override fun attachBaseContext(base: Context?) {
        super.attachBaseContext(L10n.wrap(base))
    }
    override fun onStartListening() {
        super.onStartListening()
        updateTile()
    }
    private fun updateTile() {
        var tile: Tile? = getQsTile()
        if ((tile == null)) {
            return
        }
        (tile)!!.setLabel(getString(R.string.tile_label))
        // next-7: tile icon follows traffic direction.
        var tileIcon7: Int = when (IcyVpnService.statusDirection) {
            1 -> R.drawable.ic_stat_icyng_up
            2 -> R.drawable.ic_stat_icyng_down
            3 -> R.drawable.ic_stat_icyng_updown
            else -> R.drawable.ic_stat_icyng_idle
        }
        (tile)!!.setIcon(Icon.createWithResource(this, tileIcon7))
        if ((IcyVpnService.running && (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED))) {
            (tile)!!.setState(Tile.STATE_ACTIVE)
            if ((Build.VERSION.SDK_INT >= 29)) {
                // Locked phone: generic subtitle, no config
                // name leak (batch10-28).
                (tile)!!.setSubtitle(if (isLocked) getString(R.string.widget_connected) else IcyVpnService.activeName)
            }
        } else if ((IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING)) {
            (tile)!!.setState(Tile.STATE_ACTIVE)
            if ((Build.VERSION.SDK_INT >= 29)) {
                (tile)!!.setSubtitle(getString(R.string.widget_connecting))
            }
        } else if ((IcyVpnService.statusCode == IcyVpnService.ST_ERROR)) {
            // Error is not "Disconnected" (audit v3.04 third
            // pass): the tile hid real failures.
            (tile)!!.setState(Tile.STATE_INACTIVE)
            if ((Build.VERSION.SDK_INT >= 29)) {
                var arg: String? = IcyVpnService.statusArg
                (tile)!!.setSubtitle(if (arg.isNullOrBlank())
                    getString(R.string.widget_error)
                    else getString(R.string.svc_error, arg))
            }
        } else {
            (tile)!!.setState(Tile.STATE_INACTIVE)
            if ((Build.VERSION.SDK_INT >= 29)) {
                (tile)!!.setSubtitle(getString(R.string.widget_disconnected))
            }
        }
        (tile)!!.updateTile()
    }
    override fun onClick() {
        super.onClick()
        // batch10-28: never toggle the VPN from a locked
        // phone; unlock first, then the tap is honoured.
        // isLocked/unlockAndRun are API 26+ (minSdk 24).
        if ((Build.VERSION.SDK_INT >= 26) && isLocked) {
            unlockAndRun { onClickUnlocked() }
            return
        }
        onClickUnlocked()
    }
    // batch10-20: FGS start may fail restricted; guard it
    // instead of crashing the tile process.
    private fun startSvc(i: Intent?) {
        try {
            if ((Build.VERSION.SDK_INT >= 26)) {
                startForegroundService(i)
            } else {
                startService((i)!!)
            }
        } catch (ignored: Throwable) {
        }
    }
    private fun onClickUnlocked() {
        if (IcyVpnService.running) {
            var stop: Intent? = Intent(this, IcyVpnService::class.java).setAction(IcyVpnService.ACTION_STOP)
            startSvc(stop)
        } else if ((Health.vpnConsentRequired(try {
                getSharedPreferences("icyng", Context.MODE_PRIVATE)
                    .getBoolean("proxyOnly", false)
            } catch (ignored: Throwable) { false })
            && (VpnService.prepare(this) != null))) {
            // One-time nonce in private prefs (audit v3.02):
            // exported MainActivity must not honour a bare
            // autoConnect=true from any app.
            var nonce: String? = java.util.UUID.randomUUID().toString()
            getSharedPreferences("icyng", Context.MODE_PRIVATE)
                .edit().putString("autoConnectNonce", nonce)
                .putLong("autoConnectNonceAtMs", System.currentTimeMillis())
                .commit()
            var `open`: Intent? = (Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))!!.putExtra("autoConnect", true).putExtra("autoConnectNonce", nonce)
            if ((Build.VERSION.SDK_INT >= 34)) {
                var pi: android.app.PendingIntent? = android.app.PendingIntent.getActivity(this, 71, (`open`)!!.setAction("com.ali.icyng.TILE_OPEN"), (android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE))
                startActivityAndCollapse((pi)!!)
            } else {
                startActivityAndCollapse((`open`)!!)
            }
        } else {
            var i: Intent? = Intent(this, IcyVpnService::class.java).setAction(IcyVpnService.ACTION_TOGGLE)
            startSvc(i)
        }
        updateTile()
    }
    companion object {
        @JvmStatic fun requestUpdate(ctx: Context?) {
            try {
                TileService.requestListeningState(ctx, ComponentName((ctx)!!, IcyTileService::class.java))
            } catch (ignored: Throwable) {
            }
        }
    }
}
