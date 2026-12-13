package com.pourdata.app.vpn

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

class TcpRelayManager(
    private val scope: CoroutineScope,
    private val protectSocket: (Socket) -> Boolean,
    private val writeTunPacket: (ByteArray) -> Unit,
    private val upstreamDnsProvider: () -> String = { "1.1.1.1" },
    private val localProxyPortProvider: () -> Int = { 0 },
    private val registerProxyMeta: (clientPort: Int, targetHost: String, targetPort: Int, appPackage: String) -> Unit = { _, _, _, _ -> },
    private val shouldInterceptPort: (port: Int, appPackage: String, mitmBypass: Boolean) -> Boolean = { _, _, _ -> false }
) {
    private data class SessionKey(
        val srcIp: String,
        val srcPort: Int,
        val dstIp: String,
        val dstPort: Int
    )

    private enum class TcpState {
        SYN_RECEIVED,
        ESTABLISHED,
        CLOSE_WAIT,
        CLOSED
    }

    private sealed class OutboundItem {
        class Data(val bytes: ByteArray) : OutboundItem()
        object ShutdownOutput : OutboundItem()
    }

    private class TcpSession(
        val key: SessionKey,
        val ipVersion: Int,
        val clientAddress: InetAddress,
        val clientPort: Int,
        val serverAddress: InetAddress,
        val serverPort: Int,
        val appPackage: String,
        val mitmBypass: Boolean,
        @Volatile var state: TcpState,
        @Volatile var clientSeq: Long,
        @Volatile var serverSeq: Long,
        @Volatile var clientWindow: Int,
        @Volatile var socket: Socket? = null,
        @Volatile var readerJob: Job? = null,
        @Volatile var writerJob: Job? = null,
        @Volatile var remoteFinSent: Boolean = false,
        @Volatile var clientFinReceived: Boolean = false,
        @Volatile var pendingFinSeq: Long? = null,
        val outboundChannel: Channel<OutboundItem> = Channel(Channel.UNLIMITED),
        val outOfOrderSegments: MutableMap<Long, ByteArray> = HashMap(),
        val lastActivityMs: AtomicLong = AtomicLong(System.currentTimeMillis())
    )

    private val sessions = ConcurrentHashMap<SessionKey, TcpSession>()
    private var reaperJob: Job? = null

    init {
        startReaper()
    }

    fun activeSessionCount(): Int = sessions.size

    fun handlePacket(
        packetInfo: IpPacketInfo,
        rawPacket: ByteArray,
        appPackage: String = "unknown",
        mitmBypass: Boolean = false
    ) {
        val srcIp = packetInfo.srcAddress.hostAddress ?: return
        val dstIp = packetInfo.dstAddress.hostAddress ?: return
        val key = SessionKey(srcIp, packetInfo.srcPort, dstIp, packetInfo.dstPort)
        val flags = packetInfo.tcpFlags

        if ((flags and TCP_RST) != 0) {
            sessions.remove(key)?.let { closeSession(it, sendRst = false) }
            return
        }

        if ((flags and TCP_SYN) != 0 && (flags and TCP_ACK) == 0) {
            handleSyn(key, packetInfo, appPackage, mitmBypass)
            return
        }

        val session = sessions[key] ?: return
        session.lastActivityMs.set(System.currentTimeMillis())
        if (packetInfo.tcpWindow > 0) {
            session.clientWindow = packetInfo.tcpWindow
        }

        if (packetInfo.payloadLength > 0) {
            handlePayload(session, packetInfo, rawPacket)
        }

        if ((flags and TCP_FIN) != 0) {
            handleFin(session, packetInfo)
        }
    }

    private fun handleSyn(
        key: SessionKey,
        packetInfo: IpPacketInfo,
        appPackage: String,
        mitmBypass: Boolean
    ) {
        val expectedClientSeq = (packetInfo.tcpSeq + 1L) and 0xFFFF_FFFFL
        val existing = sessions[key]
        if (existing != null && existing.state != TcpState.CLOSED && existing.clientSeq == expectedClientSeq) {
            if (existing.state == TcpState.ESTABLISHED) {
                val synAck = IpPacketParser.buildTcpPacket(
                    ipVersion = existing.ipVersion,
                    srcAddress = existing.serverAddress,
                    dstAddress = existing.clientAddress,
                    srcPort = existing.serverPort,
                    dstPort = existing.clientPort,
                    seq = (existing.serverSeq - 1L) and 0xFFFF_FFFFL,
                    ack = existing.clientSeq,
                    flags = TCP_SYN or TCP_ACK,
                    window = DEFAULT_WINDOW,
                    mss = MSS
                )
                writeTunPacket(synAck)
            }
            return
        }

        // Close any stale session with the same 4-tuple
        sessions.remove(key)?.let { closeSession(it, sendRst = false) }

        val initialServerSeq = Random.nextLong(1_000_000L, 2_000_000_000L)

        val session = TcpSession(
            key = key,
            ipVersion = packetInfo.ipVersion,
            clientAddress = packetInfo.srcAddress,
            clientPort = packetInfo.srcPort,
            serverAddress = packetInfo.dstAddress,
            serverPort = packetInfo.dstPort,
            appPackage = appPackage,
            mitmBypass = mitmBypass,
            state = TcpState.SYN_RECEIVED,
            clientSeq = expectedClientSeq,
            serverSeq = initialServerSeq,
            clientWindow = if (packetInfo.tcpWindow > 0) packetInfo.tcpWindow else DEFAULT_WINDOW
        )
        sessions[key] = session

        scope.launch(Dispatchers.IO) {
            val socket = Socket()
            try {
                socket.tcpNoDelay = true
                val proxyPort = localProxyPortProvider()
                if (shouldInterceptPort(packetInfo.dstPort, appPackage, mitmBypass) && proxyPort > 0) {
                    val loopback = InetAddress.getByName("127.0.0.1")
                    socket.bind(InetSocketAddress(loopback, 0))
                    registerProxyMeta(
                        socket.localPort,
                        packetInfo.dstAddress.hostAddress ?: "",
                        packetInfo.dstPort,
                        appPackage
                    )
                    socket.connect(InetSocketAddress(loopback, proxyPort), CONNECT_TIMEOUT_MS)
                } else {
                    if (!protectSocket(socket)) {
                        throw IOException("Failed to protect TCP socket")
                    }
                    val dstHost = packetInfo.dstAddress.hostAddress
                    val targetAddress = if ((dstHost == VIRTUAL_DNS_IP || dstHost == VIRTUAL_DNS_IPV6) && packetInfo.dstPort == PORT_DNS) {
                        InetAddress.getByName(upstreamDnsProvider().ifBlank { "1.1.1.1" })
                    } else {
                        packetInfo.dstAddress
                    }
                    socket.connect(InetSocketAddress(targetAddress, packetInfo.dstPort), CONNECT_TIMEOUT_MS)
                }

                if (sessions[key] !== session) {
                    socket.close()
                    return@launch
                }

                session.socket = socket
                session.state = TcpState.ESTABLISHED
                session.lastActivityMs.set(System.currentTimeMillis())

                // Send SYN-ACK to client
                val synAck = IpPacketParser.buildTcpPacket(
                    ipVersion = session.ipVersion,
                    srcAddress = session.serverAddress,
                    dstAddress = session.clientAddress,
                    srcPort = session.serverPort,
                    dstPort = session.clientPort,
                    seq = session.serverSeq,
                    ack = session.clientSeq,
                    flags = TCP_SYN or TCP_ACK,
                    window = DEFAULT_WINDOW,
                    mss = MSS
                )
                session.serverSeq = (session.serverSeq + 1L) and 0xFFFF_FFFFL
                writeTunPacket(synAck)

                startRemoteWriter(session, socket)
                startRemoteReader(session, socket)
            } catch (_: Exception) {
                try {
                    socket.close()
                } catch (_: IOException) {
                }
                if (sessions.remove(key, session)) {
                    sendRstForPacket(packetInfo)
                }
            }
        }
    }

    private fun handlePayload(session: TcpSession, packetInfo: IpPacketInfo, rawPacket: ByteArray) {
        if (session.socket == null) return
        val seq = packetInfo.tcpSeq
        val payloadLen = packetInfo.payloadLength

        synchronized(session) {
            val expected = session.clientSeq
            val diff = ((seq - expected) and 0xFFFF_FFFFL).let {
                if (it > 0x7FFF_FFFFL) it - 0x1_0000_0000L else it
            }
            if (diff < 0) {
                val alreadyReceived = (-diff).toInt()
                if (alreadyReceived >= payloadLen) {
                    sendAck(session)
                    return
                }
                val newOffset = packetInfo.payloadOffset + alreadyReceived
                val newLen = payloadLen - alreadyReceived
                val newBytes = rawPacket.copyOfRange(newOffset, newOffset + newLen)
                session.clientSeq = (expected + newLen) and 0xFFFF_FFFFL
                session.outboundChannel.trySend(OutboundItem.Data(newBytes))
                drainOutOfOrderSegments(session)
                sendAck(session)
                return
            }

            if (diff > 0) {
                if (session.outOfOrderSegments.size < MAX_OUT_OF_ORDER_SEGMENTS && !session.outOfOrderSegments.containsKey(seq)) {
                    session.outOfOrderSegments[seq] = rawPacket.copyOfRange(
                        packetInfo.payloadOffset,
                        packetInfo.payloadOffset + payloadLen
                    )
                }
                sendAck(session)
                return
            }

            val payload = rawPacket.copyOfRange(packetInfo.payloadOffset, packetInfo.payloadOffset + payloadLen)
            session.clientSeq = (expected + payloadLen) and 0xFFFF_FFFFL
            session.outboundChannel.trySend(OutboundItem.Data(payload))
            drainOutOfOrderSegments(session)
            sendAck(session)
        }
    }

    private fun drainOutOfOrderSegments(session: TcpSession) {
        while (true) {
            val nextSeg = session.outOfOrderSegments.remove(session.clientSeq) ?: break
            session.clientSeq = (session.clientSeq + nextSeg.size) and 0xFFFF_FFFFL
            session.outboundChannel.trySend(OutboundItem.Data(nextSeg))
        }
        if (session.pendingFinSeq == session.clientSeq) {
            session.pendingFinSeq = null
            session.clientFinReceived = true
            session.clientSeq = (session.clientSeq + 1L) and 0xFFFF_FFFFL
            sendAck(session)
            session.outboundChannel.trySend(OutboundItem.ShutdownOutput)
            if (session.remoteFinSent && sessions.remove(session.key, session)) {
                closeSession(session, sendRst = false)
            }
        }
    }

    private fun startRemoteWriter(session: TcpSession, socket: Socket) {
        session.writerJob = scope.launch(Dispatchers.IO) {
            try {
                val out = socket.getOutputStream()
                for (item in session.outboundChannel) {
                    when (item) {
                        is OutboundItem.Data -> {
                            out.write(item.bytes)
                            out.flush()
                        }
                        is OutboundItem.ShutdownOutput -> {
                            socket.shutdownOutput()
                        }
                    }
                }
            } catch (_: IOException) {
                // Do not send RST or remove session here; let startRemoteReader drain response and send FIN+ACK
            }
        }
    }

    private fun handleFin(session: TcpSession, packetInfo: IpPacketInfo) {
        synchronized(session) {
            if (session.state == TcpState.CLOSED) return
            val finDataEnd = (packetInfo.tcpSeq + packetInfo.payloadLength) and 0xFFFF_FFFFL
            if (finDataEnd == session.clientSeq) {
                session.clientFinReceived = true
                session.clientSeq = (finDataEnd + 1L) and 0xFFFF_FFFFL
                sendAck(session)
                session.outboundChannel.trySend(OutboundItem.ShutdownOutput)
                if (session.remoteFinSent && sessions.remove(session.key, session)) {
                    closeSession(session, sendRst = false)
                }
            } else if (((finDataEnd - session.clientSeq) and 0xFFFF_FFFFL) < 0x7FFF_FFFFL) {
                session.pendingFinSeq = finDataEnd
            }
        }
    }

    private fun startRemoteReader(session: TcpSession, socket: Socket) {
        session.readerJob = scope.launch(Dispatchers.IO) {
            val buffer = ByteArray(MSS)
            try {
                val input = socket.getInputStream()
                while (isActive) {
                    val read = input.read(buffer)
                    if (read == -1) {
                        // Remote EOF -> send FIN+ACK to client
                        if (!session.remoteFinSent) {
                            val finAck = IpPacketParser.buildTcpPacket(
                                ipVersion = session.ipVersion,
                                srcAddress = session.serverAddress,
                                dstAddress = session.clientAddress,
                                srcPort = session.serverPort,
                                dstPort = session.clientPort,
                                seq = session.serverSeq,
                                ack = session.clientSeq,
                                flags = TCP_FIN or TCP_ACK,
                                window = DEFAULT_WINDOW
                            )
                            session.serverSeq = (session.serverSeq + 1L) and 0xFFFF_FFFFL
                            session.remoteFinSent = true
                            session.state = TcpState.CLOSE_WAIT
                            writeTunPacket(finAck)
                        }
                        if (session.clientFinReceived && sessions.remove(session.key, session)) {
                            closeSession(session, sendRst = false)
                        }
                        break
                    }
                    if (read > 0) {
                        session.lastActivityMs.set(System.currentTimeMillis())
                        var waitedMs = 0L
                        while (isActive && session.clientWindow <= 0 && waitedMs < 1500L) {
                            delay(10L)
                            waitedMs += 10L
                        }
                        val chunk = buffer.copyOf(read)
                        val pshAck = IpPacketParser.buildTcpPacket(
                            ipVersion = session.ipVersion,
                            srcAddress = session.serverAddress,
                            dstAddress = session.clientAddress,
                            srcPort = session.serverPort,
                            dstPort = session.clientPort,
                            seq = session.serverSeq,
                            ack = session.clientSeq,
                            flags = TCP_PSH or TCP_ACK,
                            window = DEFAULT_WINDOW,
                            payload = chunk
                        )
                        session.serverSeq = (session.serverSeq + read) and 0xFFFF_FFFFL
                        writeTunPacket(pshAck)
                    }
                }
            } catch (_: IOException) {
                if (sessions.remove(session.key, session)) {
                    closeSession(session, sendRst = !session.remoteFinSent && !session.clientFinReceived)
                }
            }
        }
    }

    private fun sendAck(session: TcpSession) {
        val ackPacket = IpPacketParser.buildTcpPacket(
            ipVersion = session.ipVersion,
            srcAddress = session.serverAddress,
            dstAddress = session.clientAddress,
            srcPort = session.serverPort,
            dstPort = session.clientPort,
            seq = session.serverSeq,
            ack = session.clientSeq,
            flags = TCP_ACK,
            window = DEFAULT_WINDOW
        )
        writeTunPacket(ackPacket)
    }

    private fun sendRstForPacket(packetInfo: IpPacketInfo) {
        val rst = IpPacketParser.buildTcpPacket(
            ipVersion = packetInfo.ipVersion,
            srcAddress = packetInfo.dstAddress,
            dstAddress = packetInfo.srcAddress,
            srcPort = packetInfo.dstPort,
            dstPort = packetInfo.srcPort,
            seq = 0L,
            ack = (packetInfo.tcpSeq + packetInfo.payloadLength + if ((packetInfo.tcpFlags and TCP_SYN) != 0) 1L else 0L) and 0xFFFF_FFFFL,
            flags = TCP_RST or TCP_ACK,
            window = 0
        )
        writeTunPacket(rst)
    }

    private fun closeSession(session: TcpSession, sendRst: Boolean) {
        session.state = TcpState.CLOSED
        session.readerJob?.cancel()
        session.writerJob?.cancel()
        session.outboundChannel.close()
        if (sendRst) {
            val rst = IpPacketParser.buildTcpPacket(
                ipVersion = session.ipVersion,
                srcAddress = session.serverAddress,
                dstAddress = session.clientAddress,
                srcPort = session.serverPort,
                dstPort = session.clientPort,
                seq = session.serverSeq,
                ack = session.clientSeq,
                flags = TCP_RST or TCP_ACK,
                window = 0
            )
            writeTunPacket(rst)
        }
        try {
            session.socket?.close()
        } catch (_: IOException) {
        }
    }

    private fun startReaper() {
        reaperJob = scope.launch(Dispatchers.IO) {
            while (isActive) {
                delay(REAPER_INTERVAL_MS)
                val now = System.currentTimeMillis()
                val iterator = sessions.entries.iterator()
                while (iterator.hasNext()) {
                    val entry = iterator.next()
                    val session = entry.value
                    val timeout = if (session.state == TcpState.CLOSE_WAIT) CLOSING_TIMEOUT_MS else ESTABLISHED_TIMEOUT_MS
                    if (now - session.lastActivityMs.get() > timeout) {
                        iterator.remove()
                        closeSession(session, sendRst = false)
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
            sessions.remove(key)?.let { closeSession(it, sendRst = false) }
        }
    }

    companion object {
        private const val MSS = 1360
        private const val DEFAULT_WINDOW = 65535
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val REAPER_INTERVAL_MS = 15_000L
        private const val CLOSING_TIMEOUT_MS = 60_000L
        private const val ESTABLISHED_TIMEOUT_MS = 300_000L
        private const val VIRTUAL_DNS_IP = "10.215.173.2"
        private const val VIRTUAL_DNS_IPV6 = "fd00:1:fd00:1:fd00:1:fd00:2"
        private const val MAX_OUT_OF_ORDER_SEGMENTS = 64
    }
}
