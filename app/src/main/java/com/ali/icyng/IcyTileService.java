package com.ali.icyng;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.net.VpnService;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

/**
 * Quick Settings tile: real state from IcyVpnService, tap toggles the
 * selected profile (opens the app first when VPN consent is missing).
 */
public class IcyTileService extends TileService {

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(L10n.wrap(base));
    }

    public static void requestUpdate(Context ctx) {
        try {
            TileService.requestListeningState(ctx,
                    new ComponentName(ctx, IcyTileService.class));
        } catch (Throwable ignored) {}
    }

    @Override
    public void onStartListening() {
        super.onStartListening();
        updateTile();
    }

    private void updateTile() {
        Tile tile = getQsTile();
        if (tile == null) return;
        tile.setLabel(getString(R.string.app_name));
        tile.setIcon(Icon.createWithResource(this, R.drawable.ic_stat_orbit));
        if (IcyVpnService.running && IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED) {
            tile.setState(Tile.STATE_ACTIVE);
            if (Build.VERSION.SDK_INT >= 29) tile.setSubtitle(IcyVpnService.activeName);
        } else if (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING) {
            tile.setState(Tile.STATE_ACTIVE);
            if (Build.VERSION.SDK_INT >= 29) tile.setSubtitle(getString(R.string.widget_connecting));
        } else {
            tile.setState(Tile.STATE_INACTIVE);
            if (Build.VERSION.SDK_INT >= 29) tile.setSubtitle(getString(R.string.widget_disconnected));
        }
        tile.updateTile();
    }

    @Override
    public void onClick() {
        super.onClick();
        if (IcyVpnService.running) {
            Intent stop = new Intent(this, IcyVpnService.class)
                    .setAction(IcyVpnService.ACTION_STOP);
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(stop);
            else startService(stop);
        } else if (VpnService.prepare(this) != null) {
            Intent open = new Intent(this, MainActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    .putExtra("autoConnect", true);
            if (Build.VERSION.SDK_INT >= 34) {
                android.app.PendingIntent pi = android.app.PendingIntent.getActivity(
                        this, 0, open,
                        android.app.PendingIntent.FLAG_UPDATE_CURRENT
                                | android.app.PendingIntent.FLAG_IMMUTABLE);
                startActivityAndCollapse(pi);
            } else {
                startActivityAndCollapse(open);
            }
        } else {
            Intent i = new Intent(this, IcyVpnService.class)
                    .setAction(IcyVpnService.ACTION_TOGGLE);
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(i);
            else startService(i);
        }
        updateTile();
    }
}
