package com.pourdata.app.vpn

import java.net.InetAddress

const val PROTO_TCP = 6
const val PROTO_UDP = 17
const val PORT_DNS = 53
const val PORT_HTTP = 80
const val PORT_HTTPS = 443
const val PORT_DOT = 853

const val TCP_FIN = 0x01
const val TCP_SYN = 0x02
const val TCP_RST = 0x04
const val TCP_PSH = 0x08
const val TCP_ACK = 0x10

data class IpPacketInfo(
    val ipVersion: Int,
    val protocol: Int,
    val headerLength: Int,
    val totalLength: Int,
    val srcAddress: InetAddress,
    val dstAddress: InetAddress,
    val srcPort: Int,
    val dstPort: Int,
    val payloadOffset: Int,
    val payloadLength: Int,
    val tcpSeq: Long = 0L,
    val tcpAck: Long = 0L,
    val tcpFlags: Int = 0,
    val tcpWindow: Int = 0
)

object IpPacketParser {

    fun parse(packet: ByteArray, length: Int): IpPacketInfo? {
        if (length < 1 || length > packet.size) return null

        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4(packet, length)
            6 -> parseIpv6(packet, length)
            else -> null
        }
    }

    private fun parseIpv4(packet: ByteArray, length: Int): IpPacketInfo? {
        if (length < 20) return null

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || ihl > length) return null

        val totalLenField = readUInt16(packet, 2)
        if (totalLenField < ihl) return null
        val effectiveLength = minOf(totalLenField, length)

        val protocol = packet[9].toInt() and 0xFF
        val srcAddress = InetAddress.getByAddress(packet.copyOfRange(12, 16))
        val dstAddress = InetAddress.getByAddress(packet.copyOfRange(16, 20))

        return parseTransport(
            ipVersion = 4,
            protocol = protocol,
            headerLength = ihl,
            effectiveLength = effectiveLength,
            srcAddress = srcAddress,
            dstAddress = dstAddress,
            packet = packet
        )
    }

    private fun parseIpv6(packet: ByteArray, length: Int): IpPacketInfo? {
        if (length < 40) return null

        val headerLength = 40
        val payloadLenField = readUInt16(packet, 4)
        val effectiveLength = minOf(headerLength + payloadLenField, length)
        if (effectiveLength < headerLength) return null

        val protocol = packet[6].toInt() and 0xFF
        val srcAddress = InetAddress.getByAddress(packet.copyOfRange(8, 24))
        val dstAddress = InetAddress.getByAddress(packet.copyOfRange(24, 40))

        return parseTransport(
            ipVersion = 6,
            protocol = protocol,
            headerLength = headerLength,
            effectiveLength = effectiveLength,
            srcAddress = srcAddress,
            dstAddress = dstAddress,
            packet = packet
        )
    }

    private fun parseTransport(
        ipVersion: Int,
        protocol: Int,
        headerLength: Int,
        effectiveLength: Int,
        srcAddress: InetAddress,
        dstAddress: InetAddress,
        packet: ByteArray
    ): IpPacketInfo? {
        return when (protocol) {
            PROTO_TCP -> {
                if (effectiveLength < headerLength + 20) return null
                val srcPort = readUInt16(packet, headerLength)
                val dstPort = readUInt16(packet, headerLength + 2)
                val tcpSeq = readUInt32(packet, headerLength + 4)
                val tcpAck = readUInt32(packet, headerLength + 8)
                val dataOffset = ((packet[headerLength + 12].toInt() ushr 4) and 0x0F) * 4
                val tcpFlags = packet[headerLength + 13].toInt() and 0xFF
                val tcpWindow = readUInt16(packet, headerLength + 14)
                if (dataOffset < 20 || headerLength + dataOffset > effectiveLength) return null
                val payloadOffset = headerLength + dataOffset
                IpPacketInfo(
                    ipVersion = ipVersion,
                    protocol = protocol,
                    headerLength = headerLength,
                    totalLength = effectiveLength,
                    srcAddress = srcAddress,
                    dstAddress = dstAddress,
                    srcPort = srcPort,
                    dstPort = dstPort,
                    payloadOffset = payloadOffset,
                    payloadLength = effectiveLength - payloadOffset,
                    tcpSeq = tcpSeq,
                    tcpAck = tcpAck,
                    tcpFlags = tcpFlags,
                    tcpWindow = tcpWindow
                )
            }

            PROTO_UDP -> {
                if (effectiveLength < headerLength + 8) return null
                val srcPort = readUInt16(packet, headerLength)
                val dstPort = readUInt16(packet, headerLength + 2)
                val payloadOffset = headerLength + 8
                IpPacketInfo(
                    ipVersion = ipVersion,
                    protocol = protocol,
                    headerLength = headerLength,
                    totalLength = effectiveLength,
                    srcAddress = srcAddress,
                    dstAddress = dstAddress,
                    srcPort = srcPort,
                    dstPort = dstPort,
                    payloadOffset = payloadOffset,
                    payloadLength = effectiveLength - payloadOffset
                )
            }

            else -> {
                IpPacketInfo(
                    ipVersion = ipVersion,
                    protocol = protocol,
                    headerLength = headerLength,
                    totalLength = effectiveLength,
                    srcAddress = srcAddress,
                    dstAddress = dstAddress,
                    srcPort = 0,
                    dstPort = 0,
                    payloadOffset = headerLength,
                    payloadLength = effectiveLength - headerLength
                )
            }
        }
    }

    fun buildTcpPacket(
        ipVersion: Int,
        srcAddress: InetAddress,
        dstAddress: InetAddress,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        window: Int,
        payload: ByteArray = ByteArray(0),
        mss: Int? = null
    ): ByteArray {
        val tcpHeaderLen = if (mss != null) 24 else 20
        val dataOffsetWords = tcpHeaderLen / 4
        val tcpTotalLen = tcpHeaderLen + payload.size
        val srcBytes = srcAddress.address
        val dstBytes = dstAddress.address

        return if (ipVersion == 6 || srcBytes.size == 16) {
            val ipHeaderLen = 40
            val totalLen = ipHeaderLen + tcpTotalLen
            val out = ByteArray(totalLen)

            // IPv6 header
            out[0] = 0x60.toByte()
            writeUInt16(out, 4, tcpTotalLen)
            out[6] = PROTO_TCP.toByte()
            out[7] = 64.toByte()
            System.arraycopy(srcBytes, 0, out, 8, 16)
            System.arraycopy(dstBytes, 0, out, 24, 16)

            writeTcpHeaderAndPayload(
                out = out,
                tcpOffset = ipHeaderLen,
                srcPort = srcPort,
                dstPort = dstPort,
                seq = seq,
                ack = ack,
                dataOffsetWords = dataOffsetWords,
                flags = flags,
                window = window,
                mss = mss,
                payload = payload
            )

            val tcpChecksum = computeTransportChecksumIpv6(srcBytes, dstBytes, PROTO_TCP, out, ipHeaderLen, tcpTotalLen)
            writeUInt16(out, ipHeaderLen + 16, tcpChecksum)
            out
        } else {
            val ipHeaderLen = 20
            val totalLen = ipHeaderLen + tcpTotalLen
            val out = ByteArray(totalLen)

            // IPv4 header
            out[0] = 0x45.toByte()
            writeUInt16(out, 2, totalLen)
            out[8] = 64.toByte()
            out[9] = PROTO_TCP.toByte()
            System.arraycopy(srcBytes, 0, out, 12, 4)
            System.arraycopy(dstBytes, 0, out, 16, 4)

            val ipChecksum = computeChecksum(out, 0, ipHeaderLen)
            writeUInt16(out, 10, ipChecksum)

            writeTcpHeaderAndPayload(
                out = out,
                tcpOffset = ipHeaderLen,
                srcPort = srcPort,
                dstPort = dstPort,
                seq = seq,
                ack = ack,
                dataOffsetWords = dataOffsetWords,
                flags = flags,
                window = window,
                mss = mss,
                payload = payload
            )

            val tcpChecksum = computeTransportChecksumIpv4(srcBytes, dstBytes, PROTO_TCP, out, ipHeaderLen, tcpTotalLen)
            writeUInt16(out, ipHeaderLen + 16, tcpChecksum)
            out
        }
    }

    private fun writeTcpHeaderAndPayload(
        out: ByteArray,
        tcpOffset: Int,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        dataOffsetWords: Int,
        flags: Int,
        window: Int,
        mss: Int?,
        payload: ByteArray
    ) {
        writeUInt16(out, tcpOffset, srcPort)
        writeUInt16(out, tcpOffset + 2, dstPort)
        writeUInt32(out, tcpOffset + 4, seq)
        writeUInt32(out, tcpOffset + 8, ack)
        out[tcpOffset + 12] = ((dataOffsetWords and 0x0F) shl 4).toByte()
        out[tcpOffset + 13] = (flags and 0xFF).toByte()
        writeUInt16(out, tcpOffset + 14, window and 0xFFFF)
        // Checksum at +16 and Urgent pointer at +18 left as 0
        if (mss != null) {
            out[tcpOffset + 20] = 0x02.toByte()
            out[tcpOffset + 21] = 0x04.toByte()
            writeUInt16(out, tcpOffset + 22, mss)
        }
        if (payload.isNotEmpty()) {
            val payloadOffset = tcpOffset + dataOffsetWords * 4
            System.arraycopy(payload, 0, out, payloadOffset, payload.size)
        }
    }

    private fun computeTransportChecksumIpv4(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        packet: ByteArray,
        transportOffset: Int,
        transportLength: Int
    ): Int {
        val pseudo = ByteArray(12 + transportLength)
        System.arraycopy(srcIp, 0, pseudo, 0, 4)
        System.arraycopy(dstIp, 0, pseudo, 4, 4)
        pseudo[8] = 0
        pseudo[9] = protocol.toByte()
        writeUInt16(pseudo, 10, transportLength)
        System.arraycopy(packet, transportOffset, pseudo, 12, transportLength)
        return computeChecksum(pseudo, 0, pseudo.size)
    }

    private fun computeTransportChecksumIpv6(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        packet: ByteArray,
        transportOffset: Int,
        transportLength: Int
    ): Int {
        val pseudo = ByteArray(40 + transportLength)
        System.arraycopy(srcIp, 0, pseudo, 0, 16)
        System.arraycopy(dstIp, 0, pseudo, 16, 16)
        pseudo[32] = ((transportLength ushr 24) and 0xFF).toByte()
        pseudo[33] = ((transportLength ushr 16) and 0xFF).toByte()
        pseudo[34] = ((transportLength ushr 8) and 0xFF).toByte()
        pseudo[35] = (transportLength and 0xFF).toByte()
        pseudo[39] = protocol.toByte()
        System.arraycopy(packet, transportOffset, pseudo, 40, transportLength)
        return computeChecksum(pseudo, 0, pseudo.size)
    }

    fun buildUdpResponsePacket(request: IpPacketInfo, responsePayload: ByteArray): ByteArray {
        val udpLength = 8 + responsePayload.size
        val srcBytes = request.dstAddress.address
        val dstBytes = request.srcAddress.address
        val srcPort = request.dstPort
        val dstPort = request.srcPort

        return if (request.ipVersion == 6 || srcBytes.size == 16) {
            val ipHeaderLen = 40
            val totalLen = ipHeaderLen + udpLength
            val out = ByteArray(totalLen)

            // IPv6 header
            out[0] = 0x60.toByte()
            writeUInt16(out, 4, udpLength)
            out[6] = PROTO_UDP.toByte()
            out[7] = 64.toByte() // Hop limit
            System.arraycopy(srcBytes, 0, out, 8, 16)
            System.arraycopy(dstBytes, 0, out, 24, 16)

            // UDP header
            writeUInt16(out, ipHeaderLen, srcPort)
            writeUInt16(out, ipHeaderLen + 2, dstPort)
            writeUInt16(out, ipHeaderLen + 4, udpLength)
            System.arraycopy(responsePayload, 0, out, ipHeaderLen + 8, responsePayload.size)

            val udpChecksum = computeUdpChecksumIpv6(srcBytes, dstBytes, out, ipHeaderLen, udpLength)
            writeUInt16(out, ipHeaderLen + 6, if (udpChecksum == 0) 0xFFFF else udpChecksum)
            out
        } else {
            val ipHeaderLen = 20
            val totalLen = ipHeaderLen + udpLength
            val out = ByteArray(totalLen)

            // IPv4 header
            out[0] = 0x45.toByte()
            writeUInt16(out, 2, totalLen)
            out[8] = 64.toByte() // TTL
            out[9] = PROTO_UDP.toByte()
            System.arraycopy(srcBytes, 0, out, 12, 4)
            System.arraycopy(dstBytes, 0, out, 16, 4)

            val ipChecksum = computeChecksum(out, 0, ipHeaderLen)
            writeUInt16(out, 10, ipChecksum)

            // UDP header
            writeUInt16(out, ipHeaderLen, srcPort)
            writeUInt16(out, ipHeaderLen + 2, dstPort)
            writeUInt16(out, ipHeaderLen + 4, udpLength)
            System.arraycopy(responsePayload, 0, out, ipHeaderLen + 8, responsePayload.size)

            val udpChecksum = computeUdpChecksumIpv4(srcBytes, dstBytes, out, ipHeaderLen, udpLength)
            writeUInt16(out, ipHeaderLen + 6, if (udpChecksum == 0) 0xFFFF else udpChecksum)
            out
        }
    }

    fun buildIcmpUnreachablePacket(
        packetInfo: IpPacketInfo,
        rawPacket: ByteArray,
        rawLength: Int
    ): ByteArray? {
        val srcBytes = packetInfo.dstAddress.address
        val dstBytes = packetInfo.srcAddress.address
        return when (packetInfo.ipVersion) {
            4 -> {
                if (srcBytes.size != 4 || dstBytes.size != 4) return null
                val quotedLen = minOf(packetInfo.headerLength + 8, packetInfo.totalLength, rawLength)
                if (quotedLen <= 0) return null
                val icmpLen = 8 + quotedLen
                val totalLen = 20 + icmpLen
                val out = ByteArray(totalLen)
                out[0] = 0x45.toByte()
                writeUInt16(out, 2, totalLen)
                out[8] = 64.toByte()
                out[9] = 1.toByte()
                System.arraycopy(srcBytes, 0, out, 12, 4)
                System.arraycopy(dstBytes, 0, out, 16, 4)
                val ipChecksum = computeChecksum(out, 0, 20)
                writeUInt16(out, 10, ipChecksum)

                out[20] = 3.toByte()
                out[21] = 3.toByte()
                System.arraycopy(rawPacket, 0, out, 28, quotedLen)
                val icmpChecksum = computeChecksum(out, 20, icmpLen)
                writeUInt16(out, 22, icmpChecksum)
                out
            }
            6 -> {
                if (srcBytes.size != 16 || dstBytes.size != 16) return null
                val quotedLen = minOf(packetInfo.totalLength, rawLength, 1232)
                if (quotedLen <= 0) return null
                val icmpLen = 8 + quotedLen
                val totalLen = 40 + icmpLen
                val out = ByteArray(totalLen)
                out[0] = 0x60.toByte()
                writeUInt16(out, 4, icmpLen)
                out[6] = 58.toByte()
                out[7] = 64.toByte()
                System.arraycopy(srcBytes, 0, out, 8, 16)
                System.arraycopy(dstBytes, 0, out, 24, 16)

                out[40] = 1.toByte()
                out[41] = 4.toByte()
                System.arraycopy(rawPacket, 0, out, 48, quotedLen)
                val icmpChecksum = computeTransportChecksumIpv6(srcBytes, dstBytes, 58, out, 40, icmpLen)
                writeUInt16(out, 42, icmpChecksum)
                out
            }
            else -> null
        }
    }

    fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun computeUdpChecksumIpv4(
        srcIp: ByteArray,
        dstIp: ByteArray,
        packet: ByteArray,
        udpOffset: Int,
        udpLength: Int
    ): Int {
        val pseudoAndUdp = ByteArray(12 + udpLength)
        System.arraycopy(srcIp, 0, pseudoAndUdp, 0, 4)
        System.arraycopy(dstIp, 0, pseudoAndUdp, 4, 4)
        pseudoAndUdp[8] = 0
        pseudoAndUdp[9] = PROTO_UDP.toByte()
        writeUInt16(pseudoAndUdp, 10, udpLength)
        System.arraycopy(packet, udpOffset, pseudoAndUdp, 12, udpLength)
        return computeChecksum(pseudoAndUdp, 0, pseudoAndUdp.size)
    }

    private fun computeUdpChecksumIpv6(
        srcIp: ByteArray,
        dstIp: ByteArray,
        packet: ByteArray,
        udpOffset: Int,
        udpLength: Int
    ): Int {
        val pseudoAndUdp = ByteArray(40 + udpLength)
        System.arraycopy(srcIp, 0, pseudoAndUdp, 0, 16)
        System.arraycopy(dstIp, 0, pseudoAndUdp, 16, 16)
        pseudoAndUdp[32] = ((udpLength ushr 24) and 0xFF).toByte()
        pseudoAndUdp[33] = ((udpLength ushr 16) and 0xFF).toByte()
        pseudoAndUdp[34] = ((udpLength ushr 8) and 0xFF).toByte()
        pseudoAndUdp[35] = (udpLength and 0xFF).toByte()
        pseudoAndUdp[39] = PROTO_UDP.toByte()
        System.arraycopy(packet, udpOffset, pseudoAndUdp, 40, udpLength)
        return computeChecksum(pseudoAndUdp, 0, pseudoAndUdp.size)
    }

    private fun readUInt16(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }

    private fun readUInt32(data: ByteArray, offset: Int): Long {
        return ((data[offset].toLong() and 0xFFL) shl 24) or
            ((data[offset + 1].toLong() and 0xFFL) shl 16) or
            ((data[offset + 2].toLong() and 0xFFL) shl 8) or
            (data[offset + 3].toLong() and 0xFFL)
    }

    private fun writeUInt16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 1] = (value and 0xFF).toByte()
    }

    private fun writeUInt32(data: ByteArray, offset: Int, value: Long) {
        data[offset] = ((value ushr 24) and 0xFF).toByte()
        data[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        data[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 3] = (value and 0xFF).toByte()
    }
}
