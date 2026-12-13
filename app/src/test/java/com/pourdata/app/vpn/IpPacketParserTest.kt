package com.pourdata.app.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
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

    @Test
    fun `buildIcmpUnreachablePacket builds valid IPv4 Type 3 Code 3`() {
        val src = InetAddress.getByName("10.0.0.2")
        val dst = InetAddress.getByName("93.184.216.34")
        val template = IpPacketInfo(
            ipVersion = 4,
            protocol = 17,
            srcAddress = src,
            dstAddress = dst,
            srcPort = 54321,
            dstPort = 443,
            headerLength = 20,
            totalLength = 28,
            payloadOffset = 28,
            payloadLength = 0
        )
        val rawUdp = IpPacketParser.buildUdpResponsePacket(
            IpPacketInfo(
                ipVersion = 4,
                protocol = 17,
                srcAddress = dst,
                dstAddress = src,
                srcPort = 443,
                dstPort = 54321,
                headerLength = 20,
                totalLength = 32,
                payloadOffset = 28,
                payloadLength = 4
            ),
            byteArrayOf(1, 2, 3, 4)
        )
        val icmp = IpPacketParser.buildIcmpUnreachablePacket(template, rawUdp, rawUdp.size)!!
        assertEquals(0x45, icmp[0].toInt() and 0xFF)
        assertEquals(1, icmp[9].toInt() and 0xFF) // ICMP
        assertEquals(0, IpPacketParser.computeChecksum(icmp, 0, 20)) // IPv4 header checksum
        assertEquals(3, icmp[20].toInt() and 0xFF) // Type 3
        assertEquals(3, icmp[21].toInt() and 0xFF) // Code 3
        assertEquals(0, IpPacketParser.computeChecksum(icmp, 20, icmp.size - 20)) // ICMP checksum
    }

    @Test
    fun `buildIcmpUnreachablePacket quotes up to 548 bytes for large IPv4 packet`() {
        val src = InetAddress.getByName("10.0.0.2")
        val dst = InetAddress.getByName("93.184.216.34")
        val largePayload = ByteArray(1200) { (it and 0xFF).toByte() }
        val rawUdp = IpPacketParser.buildUdpResponsePacket(
            IpPacketInfo(
                ipVersion = 4,
                protocol = 17,
                srcAddress = dst,
                dstAddress = src,
                srcPort = 443,
                dstPort = 54321,
                headerLength = 20,
                totalLength = 28 + largePayload.size,
                payloadOffset = 28,
                payloadLength = largePayload.size
            ),
            largePayload
        )
        val parsed = IpPacketParser.parse(rawUdp, rawUdp.size)!!
        val icmp = IpPacketParser.buildIcmpUnreachablePacket(parsed, rawUdp, rawUdp.size)!!
        assertEquals(20 + 8 + 548, icmp.size)
        assertEquals(0, IpPacketParser.computeChecksum(icmp, 0, 20))
        assertEquals(0, IpPacketParser.computeChecksum(icmp, 20, icmp.size - 20))
        assertArrayEquals(rawUdp.copyOfRange(0, 548), icmp.copyOfRange(28, 28 + 548))
    }

    @Test
    fun `buildIcmpUnreachablePacket builds valid IPv6 Type 1 Code 4`() {
        val src = InetAddress.getByName("fd00::2")
        val dst = InetAddress.getByName("2606:4700::1")
        val template = IpPacketInfo(
            ipVersion = 6,
            protocol = 17,
            srcAddress = src,
            dstAddress = dst,
            srcPort = 54321,
            dstPort = 443,
            headerLength = 40,
            totalLength = 52,
            payloadOffset = 48,
            payloadLength = 4
        )
        val rawUdp = ByteArray(52).apply {
            this[0] = 0x60.toByte()
            this[6] = 17.toByte()
        }
        val icmp = IpPacketParser.buildIcmpUnreachablePacket(template, rawUdp, rawUdp.size)!!
        assertEquals(0x60, icmp[0].toInt() and 0xF0)
        assertEquals(58, icmp[6].toInt() and 0xFF) // ICMPv6
        assertEquals(1, icmp[40].toInt() and 0xFF) // Type 1
        assertEquals(4, icmp[41].toInt() and 0xFF) // Code 4
        assertEquals(40 + 8 + 52, icmp.size)
    }

    @Test
    fun `parseIpv4 rejects fragmented packets but accepts DF packets`() {
        val src = InetAddress.getByName("10.215.173.1")
        val dst = InetAddress.getByName("1.1.1.1")
        val base = IpPacketParser.buildTcpPacket(
            ipVersion = 4,
            srcAddress = src,
            dstAddress = dst,
            srcPort = 12345,
            dstPort = 443,
            seq = 1L,
            ack = 0L,
            flags = TCP_SYN,
            window = 65535
        )

        // DF flag only (0x4000) must be accepted
        val dfPkt = base.copyOf()
        dfPkt[6] = 0x40.toByte()
        dfPkt[7] = 0x00.toByte()
        assertNotNull(IpPacketParser.parse(dfPkt, dfPkt.size))

        // MF flag (0x2000) must be rejected
        val mfPkt = base.copyOf()
        mfPkt[6] = 0x20.toByte()
        mfPkt[7] = 0x00.toByte()
        assertNull(IpPacketParser.parse(mfPkt, mfPkt.size))

        // Non-zero fragment offset (0x0001) must be rejected
        val offPkt = base.copyOf()
        offPkt[6] = 0x00.toByte()
        offPkt[7] = 0x01.toByte()
        assertNull(IpPacketParser.parse(offPkt, offPkt.size))
    }

    @Test
    fun `parseIpv6 skips extension headers and drops real IPv6 fragments`() {
        val src = InetAddress.getByName("fd00:1:fd00:1:fd00:1:fd00:1").address
        val dst = InetAddress.getByName("2606:4700:4700::1111").address

        // Build IPv6 + Hop-by-Hop (8 bytes, next=60) + DestOpts (8 bytes, next=17 UDP) + UDP (8 bytes + 4 bytes payload)
        val payloadLen = 8 + 8 + 12
        val pkt = ByteArray(40 + payloadLen)
        pkt[0] = 0x60.toByte()
        pkt[4] = ((payloadLen ushr 8) and 0xFF).toByte()
        pkt[5] = (payloadLen and 0xFF).toByte()
        pkt[6] = 0.toByte() // Hop-by-Hop
        pkt[7] = 64.toByte()
        System.arraycopy(src, 0, pkt, 8, 16)
        System.arraycopy(dst, 0, pkt, 24, 16)

        // Hop-by-Hop at 40..47: next=60, hdrExtLen=0 ((0+1)*8 = 8)
        pkt[40] = 60.toByte()
        pkt[41] = 0.toByte()
        // DestOpts at 48..55: next=17 (UDP), hdrExtLen=0
        pkt[48] = PROTO_UDP.toByte()
        pkt[49] = 0.toByte()
        // UDP at 56..67: srcPort=53000, dstPort=53, len=12
        pkt[56] = ((53000 ushr 8) and 0xFF).toByte()
        pkt[57] = (53000 and 0xFF).toByte()
        pkt[58] = 0.toByte()
        pkt[59] = 53.toByte()
        pkt[60] = 0.toByte()
        pkt[61] = 12.toByte()

        val parsed = IpPacketParser.parse(pkt, pkt.size)
        assertNotNull(parsed)
        parsed!!
        assertEquals(6, parsed.ipVersion)
        assertEquals(PROTO_UDP, parsed.protocol)
        assertEquals(53000, parsed.srcPort)
        assertEquals(53, parsed.dstPort)
        assertEquals(4, parsed.payloadLength)

        // Now test IPv6 Fragment header (nextHeader=44) with M-flag set -> must return null
        val fragPkt = ByteArray(40 + 8 + 12)
        fragPkt[0] = 0x60.toByte()
        fragPkt[5] = 20.toByte()
        fragPkt[6] = 44.toByte() // Fragment
        System.arraycopy(src, 0, fragPkt, 8, 16)
        System.arraycopy(dst, 0, fragPkt, 24, 16)
        fragPkt[40] = PROTO_UDP.toByte()
        fragPkt[42] = 0x00.toByte()
        fragPkt[43] = 0x01.toByte() // M flag = 1
        assertNull(IpPacketParser.parse(fragPkt, fragPkt.size))
    }

    @Test
    fun `parse extracts TCP WSopt window scale from SYN options`() {
        val src = InetAddress.getByName("10.215.173.1")
        val dst = InetAddress.getByName("93.184.216.34")
        val syn = IpPacketParser.buildTcpPacket(
            ipVersion = 4,
            srcAddress = src,
            dstAddress = dst,
            srcPort = 50000,
            dstPort = 443,
            seq = 100L,
            ack = 0L,
            flags = TCP_SYN,
            window = 65535,
            mss = 1360,
            windowScale = 7
        )
        val parsed = IpPacketParser.parse(syn, syn.size)
        assertNotNull(parsed)
        assertEquals(7, parsed!!.tcpWindowScale)
    }
}
