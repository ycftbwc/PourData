package com.pourdata.app.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.net.InetAddress

class IpPacketParserTest {

    @Test
    fun ipv4TcpSynAndSynAckWithMssRoundTrip() {
        val src = InetAddress.getByName("10.215.173.1")
        val dst = InetAddress.getByName("1.1.1.1")

        val synPacket = IpPacketParser.buildTcpPacket(
            ipVersion = 4,
            srcAddress = src,
            dstAddress = dst,
            srcPort = 51234,
            dstPort = PORT_DOT,
            seq = 1000L,
            ack = 0L,
            flags = TCP_SYN,
            window = 65535
        )
        val parsedSyn = IpPacketParser.parse(synPacket, synPacket.size)
        assertNotNull(parsedSyn)
        parsedSyn!!
        assertEquals(4, parsedSyn.ipVersion)
        assertEquals(PROTO_TCP, parsedSyn.protocol)
        assertEquals(src, parsedSyn.srcAddress)
        assertEquals(dst, parsedSyn.dstAddress)
        assertEquals(51234, parsedSyn.srcPort)
        assertEquals(PORT_DOT, parsedSyn.dstPort)
        assertEquals(1000L, parsedSyn.tcpSeq)
        assertEquals(0L, parsedSyn.tcpAck)
        assertEquals(TCP_SYN, parsedSyn.tcpFlags)
        assertEquals(65535, parsedSyn.tcpWindow)
        assertEquals(0, parsedSyn.payloadLength)

        val synAckPacket = IpPacketParser.buildTcpPacket(
            ipVersion = 4,
            srcAddress = dst,
            dstAddress = src,
            srcPort = PORT_DOT,
            dstPort = 51234,
            seq = 2000L,
            ack = 1001L,
            flags = TCP_SYN or TCP_ACK,
            window = 65535,
            mss = 1360
        )
        val parsedSynAck = IpPacketParser.parse(synAckPacket, synAckPacket.size)
        assertNotNull(parsedSynAck)
        parsedSynAck!!
        assertEquals(44, parsedSynAck.totalLength) // 20 IP + 24 TCP (with 4-byte MSS option)
        assertEquals(TCP_SYN or TCP_ACK, parsedSynAck.tcpFlags)
        assertEquals(2000L, parsedSynAck.tcpSeq)
        assertEquals(1001L, parsedSynAck.tcpAck)
        assertEquals(0, parsedSynAck.payloadLength)
        // Verify MSS option bytes at offset 40..43
        assertEquals(0x02.toByte(), synAckPacket[40])
        assertEquals(0x04.toByte(), synAckPacket[41])
        assertEquals(((1360 ushr 8) and 0xFF).toByte(), synAckPacket[42])
        assertEquals((1360 and 0xFF).toByte(), synAckPacket[43])
    }

    @Test
    fun ipv4TcpPshAckWithPayloadAndFinRstRoundTrip() {
        val src = InetAddress.getByName("10.215.173.1")
        val dst = InetAddress.getByName("8.8.8.8")
        val payload = "hello-dot".toByteArray(Charsets.UTF_8)

        val pshAck = IpPacketParser.buildTcpPacket(
            ipVersion = 4,
            srcAddress = src,
            dstAddress = dst,
            srcPort = 40000,
            dstPort = 853,
            seq = 0x80000001L,
            ack = 0x12345678L,
            flags = TCP_PSH or TCP_ACK,
            window = 32768,
            payload = payload
        )
        val parsed = IpPacketParser.parse(pshAck, pshAck.size)!!
        assertEquals(0x80000001L, parsed.tcpSeq)
        assertEquals(0x12345678L, parsed.tcpAck)
        assertEquals(TCP_PSH or TCP_ACK, parsed.tcpFlags)
        assertEquals(32768, parsed.tcpWindow)
        assertEquals(payload.size, parsed.payloadLength)
        assertArrayEquals(
            payload,
            pshAck.copyOfRange(parsed.payloadOffset, parsed.payloadOffset + parsed.payloadLength)
        )

        val finPacket = IpPacketParser.buildTcpPacket(
            ipVersion = 4,
            srcAddress = src,
            dstAddress = dst,
            srcPort = 40000,
            dstPort = 853,
            seq = 100L,
            ack = 200L,
            flags = TCP_FIN or TCP_ACK,
            window = 1024
        )
        assertEquals(TCP_FIN or TCP_ACK, IpPacketParser.parse(finPacket, finPacket.size)!!.tcpFlags)

        val rstPacket = IpPacketParser.buildTcpPacket(
            ipVersion = 4,
            srcAddress = dst,
            dstAddress = src,
            srcPort = 853,
            dstPort = 40000,
            seq = 0L,
            ack = 101L,
            flags = TCP_RST or TCP_ACK,
            window = 0
        )
        assertEquals(TCP_RST or TCP_ACK, IpPacketParser.parse(rstPacket, rstPacket.size)!!.tcpFlags)
    }

    @Test
    fun ipv6TcpPshAckRoundTrip() {
        val src = InetAddress.getByName("fd00:1:fd00:1:fd00:1:fd00:1")
        val dst = InetAddress.getByName("2606:4700:4700::1111")
        val payload = byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x05)

        val packet = IpPacketParser.buildTcpPacket(
            ipVersion = 6,
            srcAddress = src,
            dstAddress = dst,
            srcPort = 55555,
            dstPort = PORT_DOT,
            seq = 42L,
            ack = 84L,
            flags = TCP_PSH or TCP_ACK,
            window = 65535,
            payload = payload
        )
        val parsed = IpPacketParser.parse(packet, packet.size)
        assertNotNull(parsed)
        parsed!!
        assertEquals(6, parsed.ipVersion)
        assertEquals(PROTO_TCP, parsed.protocol)
        assertEquals(src, parsed.srcAddress)
        assertEquals(dst, parsed.dstAddress)
        assertEquals(55555, parsed.srcPort)
        assertEquals(PORT_DOT, parsed.dstPort)
        assertEquals(42L, parsed.tcpSeq)
        assertEquals(84L, parsed.tcpAck)
        assertEquals(TCP_PSH or TCP_ACK, parsed.tcpFlags)
        assertEquals(payload.size, parsed.payloadLength)
        assertArrayEquals(
            payload,
            packet.copyOfRange(parsed.payloadOffset, parsed.payloadOffset + parsed.payloadLength)
        )
    }
}
