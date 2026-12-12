package com.pourdata.app.vpn

import java.net.InetAddress

const val PROTO_TCP = 6
const val PROTO_UDP = 17
const val PORT_DNS = 53
const val PORT_HTTP = 80
const val PORT_HTTPS = 443
const val PORT_DOT = 853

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
    val payloadLength: Int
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
                val dataOffset = ((packet[headerLength + 12].toInt() ushr 4) and 0x0F) * 4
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
                    payloadLength = effectiveLength - payloadOffset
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

    private fun writeUInt16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 1] = (value and 0xFF).toByte()
    }
}
