package com.pourdata.app.vpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.pourdata.app.ui.MainActivity

class PourDataTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        val tile = qsTile ?: return
        val status = VpnStateHolder.status.value

        tile.state = if (status.isRunning && !status.isPaused) {
            Tile.STATE_ACTIVE
        } else {
            Tile.STATE_INACTIVE
        }
        tile.label = "PourData"

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                !status.isRunning -> "Off"
                status.isPaused -> "Paused"
                status.mode == VpnMode.DEEP_OPTIMIZATION -> "Active (Deep)"
                else -> "Active (DNS)"
            }
        }

        tile.updateTile()
    }

    override fun onClick() {
        super.onClick()
        val status = VpnStateHolder.status.value

        if (status.isRunning) {
            val stopIntent = Intent(this, PourDataVpnService::class.java).apply {
                action = VpnNotificationManager.ACTION_STOP
            }
            startService(stopIntent)
        } else {
            val prepareIntent = VpnService.prepare(this)
            if (prepareIntent == null) {
                val startIntent = Intent(this, PourDataVpnService::class.java).apply {
                    action = VpnNotificationManager.ACTION_START
                }
                ContextCompat.startForegroundService(this, startIntent)
            } else {
                val activityIntent = Intent(this, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val pendingIntent = PendingIntent.getActivity(
                        this,
                        0,
                        activityIntent,
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                    )
                    startActivityAndCollapse(pendingIntent)
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(activityIntent)
                }
            }
        }
    }
}
