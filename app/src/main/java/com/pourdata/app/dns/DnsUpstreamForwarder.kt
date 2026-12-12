package com.pourdata.app.dns

import java.io.DataInputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

class DnsUpstreamForwarder(
    private val primaryDns: String = "1.1.1.1",
    private val fallbackDns: String = "8.8.8.8",
    private val timeoutMs: Int = 2500,
    private val protectSocket: (DatagramSocket) -> Boolean = { true },
    private val protectTcpSocket: (Socket) -> Boolean = { true },
) {
    fun forwardUdpQuery(queryBytes: ByteArray): ByteArray? {
        if (queryBytes.isEmpty()) return null

        return queryUpstream(primaryDns, queryBytes)
            ?: queryUpstream(fallbackDns, queryBytes)
    }

    fun forwardTcpQuery(queryBytes: ByteArray): ByteArray? {
        if (queryBytes.isEmpty()) return null

        return queryUpstreamTcp(primaryDns, queryBytes)
            ?: queryUpstreamTcp(fallbackDns, queryBytes)
    }

    private fun queryUpstreamTcp(dnsServer: String, queryBytes: ByteArray): ByteArray? {
        var socket: Socket? = null
        return try {
            socket = Socket()
            if (!protectTcpSocket(socket)) {
                return null
            }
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
        private const val MAX_UDP_DNS_SIZE = 4096
    }
}
