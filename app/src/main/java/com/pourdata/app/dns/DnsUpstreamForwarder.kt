package com.pourdata.app.dns

import java.io.DataInputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import com.pourdata.app.vpn.createProtectedTcpSocket
import java.net.Socket

class DnsUpstreamForwarder(
    private val primaryDnsProvider: () -> String,
    private val fallbackDns: String = "8.8.8.8",
    private val timeoutMs: Int = DEFAULT_TIMEOUT_MS,
    private val protectSocket: (DatagramSocket) -> Boolean = { true },
    private val protectTcpSocket: (Socket) -> Boolean = { true },
    private val systemDnsServersProvider: () -> List<String> = { emptyList() },
    private val ipv6EnabledProvider: () -> Boolean = { true },
) {
    constructor(
        primaryDns: String = "1.1.1.1",
        fallbackDns: String = "8.8.8.8",
        timeoutMs: Int = DEFAULT_TIMEOUT_MS,
        protectSocket: (DatagramSocket) -> Boolean = { true },
        protectTcpSocket: (Socket) -> Boolean = { true },
    ) : this(
        primaryDnsProvider = { primaryDns },
        fallbackDns = fallbackDns,
        timeoutMs = timeoutMs,
        protectSocket = protectSocket,
        protectTcpSocket = protectTcpSocket
    )

    internal fun upstreamServers(): List<String> {
        val ipv6Enabled = ipv6EnabledProvider()
        val primary = primaryDnsProvider().trim().ifBlank { DEFAULT_PRIMARY_DNS }
        val candidates = buildList {
            add(primary)
            addAll(systemDnsServersProvider())
            add(fallbackDns)
            if (ipv6Enabled) {
                add(IPV6_PRIMARY_DNS)
                add(IPV6_FALLBACK_DNS)
            }
        }
        return candidates
            .map { it.trim() }
            .filter { it.isNotBlank() }
            .filter { ipv6Enabled || !it.contains(':') }
            .distinct()
    }

    fun forwardUdpQuery(queryBytes: ByteArray): ByteArray? {
        if (queryBytes.isEmpty()) return null

        for (server in upstreamServers()) {
            val resp = queryUpstream(server, queryBytes)
            if (resp != null) return resp
        }
        return null
    }

    fun forwardTcpQuery(queryBytes: ByteArray): ByteArray? {
        if (queryBytes.isEmpty()) return null

        for (server in upstreamServers()) {
            val resp = queryUpstreamTcp(server, queryBytes)
            if (resp != null) return resp
        }
        return null
    }

    fun clampResponseForUdp(responseBytes: ByteArray, query: ParsedDnsQuery?): ByteArray {
        if (responseBytes.size <= MAX_UDP_DNS_SIZE) return responseBytes
        if (query != null) {
            val truncated = DnsPacket.buildEmptyNoErrorResponse(query)
            if (truncated.size >= 4) {
                // Set TC (Truncation) bit (0x0200) in DNS header flags so client retries over TCP/53
                truncated[2] = ((truncated[2].toInt() and 0xFF) or 0x02).toByte()
            }
            return truncated
        }
        val clamped = responseBytes.copyOf(MAX_UDP_DNS_SIZE)
        if (clamped.size >= 4) {
            clamped[2] = ((clamped[2].toInt() and 0xFF) or 0x02).toByte()
        }
        return clamped
    }

    private fun queryUpstreamTcp(dnsServer: String, queryBytes: ByteArray): ByteArray? {
        var socket: Socket? = null
        return try {
            socket = createProtectedTcpSocket(protectTcpSocket) ?: return null
            val address = InetAddress.getByName(dnsServer)
            socket.connect(InetSocketAddress(address, DNS_PORT), timeoutMs)
            socket.soTimeout = timeoutMs

            val out = socket.getOutputStream()
            val len = queryBytes.size
            val framed = ByteArray(2 + len)
            framed[0] = ((len ushr 8) and 0xFF).toByte()
            framed[1] = (len and 0xFF).toByte()
            System.arraycopy(queryBytes, 0, framed, 2, len)
            out.write(framed)
            out.flush()

            val input = DataInputStream(socket.getInputStream())
            val respLen = input.readUnsignedShort()
            if (respLen <= 0 || respLen > 65535) return null
            val resp = ByteArray(respLen)
            input.readFully(resp)
            resp
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        } finally {
            try {
                socket?.close()
            } catch (_: IOException) {
            }
        }
    }

    private fun queryUpstream(dnsServer: String, queryBytes: ByteArray): ByteArray? {
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            socket.soTimeout = timeoutMs
            if (!protectSocket(socket)) {
                return null
            }

            val address = InetAddress.getByName(dnsServer)
            val requestPacket = DatagramPacket(queryBytes, queryBytes.size, address, DNS_PORT)
            socket.send(requestPacket)

            val responseBuffer = ByteArray(MAX_UDP_DNS_SIZE)
            val responsePacket = DatagramPacket(responseBuffer, responseBuffer.size)
            socket.receive(responsePacket)

            responseBuffer.copyOf(responsePacket.length)
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        } finally {
            socket?.close()
        }
    }

    companion object {
        private const val DNS_PORT = 53
        private const val DEFAULT_TIMEOUT_MS = 1_200
        private const val DEFAULT_PRIMARY_DNS = "1.1.1.1"
        private const val IPV6_PRIMARY_DNS = "2606:4700:4700::1111"
        private const val IPV6_FALLBACK_DNS = "2001:4860:4860::8888"
        const val MAX_UDP_DNS_SIZE = 4096
    }
}
