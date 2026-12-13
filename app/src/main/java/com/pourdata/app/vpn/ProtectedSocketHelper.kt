package com.pourdata.app.vpn

import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Allocates a TCP socket with an initialized native file descriptor before calling
 * [protectSocket] (`VpnService.protect`). Uninitialized `Socket()` instances do not
 * hold a valid kernel fd yet, causing `VpnService.protect` to return false.
 */
internal fun createProtectedTcpSocket(
    protectSocket: (Socket) -> Boolean,
    tcpNoDelay: Boolean = true
): Socket? {
    val socket = Socket()
    return try {
        socket.tcpNoDelay = tcpNoDelay
        if (!protectSocket(socket)) {
            runCatching { socket.close() }
            null
        } else {
            socket
        }
    } catch (e: Exception) {
        runCatching { socket.close() }
        throw e
    }
}

/**
 * Connects a protected TCP socket to [primaryIp]:[port]. Resolves alternate IPs via
 * [resolveAlternateIps] lazily only if connecting to [primaryIp] fails, avoiding an
 * extra blocking DNS lookup on the hot path of every connection.
 */
internal fun connectProtectedUpstream(
    primaryIp: String,
    port: Int,
    fallbackHost: String,
    protectSocket: (Socket) -> Boolean,
    resolveAlternateIps: (String) -> List<InetAddress>,
    firstAttemptTimeoutMs: Int,
    connectTimeoutMs: Int,
    readTimeoutMs: Int = 0
): Socket {
    fun tryConnect(ip: String, timeoutMs: Int): Socket {
        val sock = createProtectedTcpSocket(protectSocket)
            ?: throw IOException("protectSocket failed for $ip:$port")
        try {
            sock.connect(InetSocketAddress(ip, port), timeoutMs)
            if (readTimeoutMs > 0) {
                sock.soTimeout = readTimeoutMs
            }
            return sock
        } catch (e: Exception) {
            runCatching { sock.close() }
            throw e
        }
    }

    var lastError: Exception? = null
    try {
        return tryConnect(primaryIp, firstAttemptTimeoutMs)
    } catch (e: Exception) {
        lastError = e
    }

    val primaryIsV6 = primaryIp.contains(':')
    val alternates = runCatching { resolveAlternateIps(fallbackHost) }
        .getOrDefault(emptyList())
        .mapNotNull { it.hostAddress }
        .filter { it.isNotBlank() && it != primaryIp }
        .distinct()
        .let { list ->
            if (primaryIsV6) list.sortedBy { if (it.contains(':')) 1 else 0 } else list
        }

    for (candidateIp in alternates) {
        try {
            return tryConnect(candidateIp, connectTimeoutMs)
        } catch (e: Exception) {
            lastError = e
        }
    }

    throw lastError ?: IOException("All upstream connection attempts failed for $fallbackHost:$port")
}
