package com.pourdata.app.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

class AppUidResolver(private val context: Context) {

    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val packageManager = context.packageManager
    private val uidCache = ConcurrentHashMap<Int, String>()

    fun resolvePackageName(
        protocol: Int,
        srcAddress: InetAddress,
        srcPort: Int,
        dstAddress: InetAddress,
        dstPort: Int
    ): String {
        val uid = resolveUid(protocol, srcAddress, srcPort, dstAddress, dstPort)
        if (uid == Process.INVALID_UID || uid < 0) {
            return "unknown"
        }

        return uidCache.getOrPut(uid) {
            val packages = packageManager.getPackagesForUid(uid)
            packages?.firstOrNull() ?: "unknown"
        }
    }

    private fun resolveUid(
        protocol: Int,
        srcAddress: InetAddress,
        srcPort: Int,
        dstAddress: InetAddress,
        dstPort: Int
    ): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return Process.INVALID_UID
        }

        return try {
            val local = InetSocketAddress(srcAddress, srcPort)
            val remote = InetSocketAddress(dstAddress, dstPort)
            connectivityManager.getConnectionOwnerUid(protocol, local, remote)
        } catch (_: SecurityException) {
            Process.INVALID_UID
        } catch (_: Exception) {
            Process.INVALID_UID
        }
    }

    fun isActiveNetworkMetered(): Boolean {
        return connectivityManager.isActiveNetworkMetered
    }
}
