package com.pourdata.app.dns

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

class DnsUpstreamForwarder(
    private val primaryDns: String = "1.1.1.1",
    private val fallbackDns: String = "8.8.8.8",
    private val timeoutMs: Int = 2500,
    private val protectSocket: (DatagramSocket) -> Boolean = { true },
) {
    fun forwardUdpQuery(queryBytes: ByteArray): ByteArray? {
        if (queryBytes.isEmpty()) return null

        return queryUpstream(primaryDns, queryBytes)
            ?: queryUpstream(fallbackDns, queryBytes)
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
        private const val MAX_UDP_DNS_SIZE = 4096
    }
}
