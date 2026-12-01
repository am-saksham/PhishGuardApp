package com.phishguard.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.phishguard.android.R
import com.phishguard.android.ui.MainActivity

object ThreatNotifier {
    const val CHANNEL_VPN_STATUS = "phishguard_vpn_status"
    const val CHANNEL_THREAT_ALERT = "phishguard_threat_alerts"
    const val VPN_NOTIFICATION_ID = 1001

    fun ensureChannels(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val statusChannel =
            NotificationChannel(
                CHANNEL_VPN_STATUS,
                context.getString(R.string.vpn_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Persistent status for PhishGuard local DNS shield"
            }
        val alertChannel =
            NotificationChannel(
                CHANNEL_THREAT_ALERT,
                context.getString(R.string.threat_channel_name),
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = "Alerts when a malicious phishing domain is blocked via DNS"
            }
        manager.createNotificationChannel(statusChannel)
        manager.createNotificationChannel(alertChannel)
    }

    fun buildVpnForegroundNotification(context: Context): Notification {
        ensureChannels(context)
        val launchIntent = Intent(context, MainActivity::class.java)
        val pending =
            PendingIntent.getActivity(
                context,
                0,
                launchIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        return NotificationCompat
            .Builder(context, CHANNEL_VPN_STATUS)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("PhishGuard DNS Shield Active")
            .setContentText("Inspecting outbound DNS queries locally in <15ms")
            .setOngoing(true)
            .setContentIntent(pending)
            .build()
    }

    fun notifyBlockedDomain(
        context: Context,
        domain: String,
        reason: String,
    ) {
        ensureChannels(context)
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val notification =
            NotificationCompat
                .Builder(context, CHANNEL_THREAT_ALERT)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("PhishGuard Blocked Phishing Domain")
                .setContentText("$domain ($reason)")
                .setStyle(
                    NotificationCompat
                        .BigTextStyle()
                        .bigText("Blocked DNS resolution for $domain via NXDOMAIN ($reason)."),
                ).setAutoCancel(true)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .build()
        val id = (domain.hashCode() and 0x0FFF) + 2000
        manager.notify(id, notification)
    }
}
