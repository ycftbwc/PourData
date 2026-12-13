package com.pourdata.app.vpn

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.PortUnreachableException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

class UdpRelayManager(
    private val scope: CoroutineScope,
    private val protectSocket: (DatagramSocket) -> Boolean,
    private val writeTunPacket: (ByteArray) -> Unit,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private data class SessionKey(
        val srcIp: String,
        val srcPort: Int,
        val dstIp: String,
        val dstPort: Int
    )

    private class UdpSession(
        val key: SessionKey,
        val templatePacket: IpPacketInfo,
        val socket: DatagramSocket,
        val outboundChannel: Channel<ByteArray> = Channel(Channel.UNLIMITED),
        @Volatile var writerJob: Job? = null,
        @Volatile var readerJob: Job? = null,
        val lastActivityMs: AtomicLong = AtomicLong(System.currentTimeMillis())
    )

    private val sessions = ConcurrentHashMap<SessionKey, UdpSession>()
    private var reaperJob: Job? = null

    init {
        startReaper()
    }

    fun activeSessionCount(): Int = sessions.size

    fun handlePacket(packetInfo: IpPacketInfo, rawPacket: ByteArray) {
        if (packetInfo.payloadLength <= 0) return
        val srcIp = packetInfo.srcAddress.hostAddress ?: return
        val dstIp = packetInfo.dstAddress.hostAddress ?: return
        val key = SessionKey(srcIp, packetInfo.srcPort, dstIp, packetInfo.dstPort)
        val payload = rawPacket.copyOfRange(
            packetInfo.payloadOffset,
            packetInfo.payloadOffset + packetInfo.payloadLength
        )

        var session = sessions[key]
        if (session == null) {
            session = createSession(key, packetInfo) ?: return
        }
        session.lastActivityMs.set(System.currentTimeMillis())
        session.outboundChannel.trySend(payload)
    }

    private fun createSession(key: SessionKey, templatePacket: IpPacketInfo): UdpSession? {
        val socket = try {
            DatagramSocket()
        } catch (_: IOException) {
            return null
        }

        if (!protectSocket(socket)) {
            socket.close()
            return null
        }

        val session = UdpSession(
            key = key,
            templatePacket = templatePacket,
            socket = socket
        )
        val existing = sessions.putIfAbsent(key, session)
        if (existing != null) {
            socket.close()
            return existing
        }

        session.writerJob = scope.launch(ioDispatcher) {
            try {
                for (payload in session.outboundChannel) {
                    if (socket.isClosed) break
                    val datagram = DatagramPacket(
                        payload,
                        payload.size,
                        templatePacket.dstAddress,
                        templatePacket.dstPort
                    )
                    try {
                        socket.send(datagram)
                    } catch (_: PortUnreachableException) {
                        // Transient ICMP unreachable; keep NAT socket & ephemeral source port alive
                    } catch (_: IOException) {
                        if (socket.isClosed) break
                        // Transient ENOBUFS / network hiccup; keep socket alive
                    }
                }
            } catch (_: SecurityException) {
                if (sessions.remove(key, session)) {
                    closeSession(session)
                }
            }
        }

        session.readerJob = scope.launch(ioDispatcher) {
            val buffer = ByteArray(MAX_UDP_PAYLOAD)
            var consecutiveErrors = 0
            try {
                while (isActive && !socket.isClosed) {
                    val responseDatagram = DatagramPacket(buffer, buffer.size)
                    try {
                        socket.receive(responseDatagram)
                        consecutiveErrors = 0
                    } catch (_: PortUnreachableException) {
                        // Transient ICMP unreachable; keep socket alive
                        continue
                    } catch (_: IOException) {
                        if (!isActive || socket.isClosed) break
                        consecutiveErrors++
                        if (consecutiveErrors >= MAX_CONSECUTIVE_IO_ERRORS) break
                        delay(10L)
                        continue
                    }
                    session.lastActivityMs.set(System.currentTimeMillis())
                    val responsePayload = buffer.copyOf(responseDatagram.length)
                    val tunPacket = IpPacketParser.buildUdpResponsePacket(
                        session.templatePacket,
                        responsePayload
                    )
                    writeTunPacket(tunPacket)
                }
            } finally {
                if (sessions.remove(key, session)) {
                    closeSession(session)
                }
            }
        }

        return session
    }

    private fun closeSession(session: UdpSession) {
        session.outboundChannel.close()
        session.writerJob?.cancel()
        session.readerJob?.cancel()
        try {
            session.socket.close()
        } catch (_: Exception) {
        }
    }

    private fun startReaper() {
        reaperJob = scope.launch(ioDispatcher) {
            while (isActive) {
                delay(REAPER_INTERVAL_MS)
                val now = System.currentTimeMillis()
                val iterator = sessions.entries.iterator()
                while (iterator.hasNext()) {
                    val entry = iterator.next()
                    val session = entry.value
                    if (now - session.lastActivityMs.get() > IDLE_TIMEOUT_MS) {
                        iterator.remove()
                        closeSession(session)
                    }
                }
            }
        }
    }

    fun closeAll() {
        reaperJob?.cancel()
        reaperJob = null
        val keys = sessions.keys.toList()
        for (key in keys) {
            sessions.remove(key)?.let { closeSession(it) }
        }
    }

    companion object {
        private const val MAX_UDP_PAYLOAD = 9940
        private const val MAX_CONSECUTIVE_IO_ERRORS = 16
        private const val REAPER_INTERVAL_MS = 10_000L
        private const val IDLE_TIMEOUT_MS = 120_000L
    }
}
