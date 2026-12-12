package com.pourdata.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import com.pourdata.app.ui.MainActivity
import java.util.Locale

class VpnNotificationManager(private val context: Context) {

    private val notificationManager =
        context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

    init {
        createNotificationChannel()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "PourData VPN Protection",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Persistent notification for PourData VPN service"
                setShowBadge(false)
            }
            notificationManager.createNotificationChannel(channel)
        }
    }

    fun buildNotification(
        status: VpnStatus,
        bytesSaved: Long = 0L,
        trackersBlocked: Int = 0
    ): Notification {
        val modeLabel = when (status.mode) {
            VpnMode.DNS_ONLY -> "DNS-Only"
            VpnMode.DEEP_OPTIMIZATION -> "Deep Optimization"
        }

        val stateLabel = if (status.isPaused) "Paused" else "Active ($modeLabel)"
        val savedFormatted = formatBytes(bytesSaved)
        val contentText = "Saved $savedFormatted • $trackersBlocked trackers blocked"

        val contentIntent = PendingIntent.getActivity(
            context,
            0,
            Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val toggleAction = if (status.isPaused) {
            val resumeIntent = Intent(context, PourDataVpnService::class.java).apply {
                action = ACTION_RESUME
            }
            val resumePendingIntent = PendingIntent.getService(
                context,
                1,
                resumeIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            NotificationCompat.Action.Builder(
                android.R.drawable.ic_media_play,
                "Resume",
                resumePendingIntent
            ).build()
        } else {
            val pauseIntent = Intent(context, PourDataVpnService::class.java).apply {
                action = ACTION_PAUSE
            }
            val pausePendingIntent = PendingIntent.getService(
                context,
                2,
                pauseIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            NotificationCompat.Action.Builder(
                android.R.drawable.ic_media_pause,
                "Pause",
                pausePendingIntent
            ).build()
        }

        val stopIntent = Intent(context, PourDataVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            context,
            3,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopAction = NotificationCompat.Action.Builder(
            android.R.drawable.ic_menu_close_clear_cancel,
            "Stop",
            stopPendingIntent
        ).build()

        return NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("PourData • $stateLabel")
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(contentIntent)
            .addAction(toggleAction)
            .addAction(stopAction)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    fun updateNotification(
        status: VpnStatus,
        bytesSaved: Long = 0L,
        trackersBlocked: Int = 0
    ) {
        notificationManager.notify(
            NOTIFICATION_ID,
            buildNotification(status, bytesSaved, trackersBlocked)
        )
    }

    fun formatBytes(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024.0) return String.format(Locale.US, "%.1f MB", mb)
        val gb = mb / 1024.0
        return String.format(Locale.US, "%.2f GB", gb)
    }

    companion object {
        const val CHANNEL_ID = "pourdata_vpn_channel"
        const val NOTIFICATION_ID = 1001
        const val ACTION_START = "com.pourdata.app.vpn.ACTION_START"
        const val ACTION_STOP = "com.pourdata.app.vpn.ACTION_STOP"
        const val ACTION_PAUSE = "com.pourdata.app.vpn.ACTION_PAUSE"
        const val ACTION_RESUME = "com.pourdata.app.vpn.ACTION_RESUME"
    }
}
