package com.pourdata.app.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build

data class PrivateDnsStatus(
    val isActive: Boolean = false,
    val serverName: String? = null,
    val isStrictMode: Boolean = false
)

object PrivateDnsDetector {

    fun detect(context: Context): PrivateDnsStatus {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return PrivateDnsStatus()
        }
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return PrivateDnsStatus()
            val network = cm.activeNetwork ?: return PrivateDnsStatus()
            val linkProperties = cm.getLinkProperties(network) ?: return PrivateDnsStatus()
            val isActive = linkProperties.isPrivateDnsActive
            val serverName = linkProperties.privateDnsServerName
            PrivateDnsStatus(
                isActive = isActive,
                serverName = serverName,
                isStrictMode = isActive && !serverName.isNullOrBlank()
            )
        } catch (_: SecurityException) {
            PrivateDnsStatus()
        } catch (_: Exception) {
            PrivateDnsStatus()
        }
    }
}
