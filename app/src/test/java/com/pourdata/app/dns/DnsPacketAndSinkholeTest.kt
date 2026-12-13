package com.pourdata.app.dns

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class DnsPacketAndSinkholeTest {

    private fun readUInt16(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }

    @Test
    fun buildQueryAndParseQueryRoundTripForA() {
        val raw = DnsPacket.buildQuery("ads.example.com", qType = DnsPacket.TYPE_A, id = 0x4242)
        val parsed = DnsPacket.parseQuery(raw)

        assertNotNull(parsed)
        parsed!!
        assertEquals(0x4242, parsed.header.id)
        assertEquals(1, parsed.header.qdCount)
        assertEquals("ads.example.com", parsed.question.name)
        assertEquals(DnsPacket.TYPE_A, parsed.question.qType)
        assertEquals(DnsPacket.CLASS_IN, parsed.question.qClass)
        assertEquals(raw.size, parsed.questionEndOffset)
    }

    @Test
    fun buildQueryAndParseQueryRoundTripForAAAA() {
        val raw = DnsPacket.buildQuery("ipv6.tracker.net", qType = DnsPacket.TYPE_AAAA, id = 0xBEEF)
        val parsed = DnsPacket.parseQuery(raw)

        assertNotNull(parsed)
        parsed!!
        assertEquals(0xBEEF, parsed.header.id)
        assertEquals("ipv6.tracker.net", parsed.question.name)
        assertEquals(DnsPacket.TYPE_AAAA, parsed.question.qType)
        assertEquals(DnsPacket.CLASS_IN, parsed.question.qClass)
    }

    @Test
    fun buildSinkholeResponseZeroIpForA() {
        val rawQuery = DnsPacket.buildQuery("doubleclick.net", qType = DnsPacket.TYPE_A, id = 0x1122)
        val parsed = DnsPacket.parseQuery(rawQuery)!!
        val response = DnsPacket.buildSinkholeResponse(parsed, SinkholeMode.ZERO_IP)

        assertEquals(0x1122, readUInt16(response, 0))
        val flags = readUInt16(response, 2)
        assertTrue("QR bit must be 1", (flags and 0x8000) != 0)
        assertEquals("RCODE must be 0 (NOERROR)", 0, flags and 0x000F)
        assertEquals(1, readUInt16(response, 4)) // QDCOUNT
        assertEquals(1, readUInt16(response, 6)) // ANCOUNT

        // Last 4 bytes of A record RDATA must be 0.0.0.0
        val rdata = response.copyOfRange(response.size - 4, response.size)
        assertArrayEquals(byteArrayOf(0, 0, 0, 0), rdata)
        // RDLENGTH right before RDATA must be 4
        assertEquals(4, readUInt16(response, response.size - 6))
    }

    @Test
    fun buildSinkholeResponseZeroIpForAAAA() {
        val rawQuery = DnsPacket.buildQuery("doubleclick.net", qType = DnsPacket.TYPE_AAAA, id = 0x3344)
        val parsed = DnsPacket.parseQuery(rawQuery)!!
        val response = DnsPacket.buildSinkholeResponse(parsed, SinkholeMode.ZERO_IP)

        assertEquals(0x3344, readUInt16(response, 0))
        val flags = readUInt16(response, 2)
        assertTrue("QR bit must be 1", (flags and 0x8000) != 0)
        assertEquals(1, readUInt16(response, 6)) // ANCOUNT

        // Last 16 bytes of AAAA record RDATA must be :: (all zeros)
        val rdata = response.copyOfRange(response.size - 16, response.size)
        assertArrayEquals(ByteArray(16) { 0 }, rdata)
        assertEquals(16, readUInt16(response, response.size - 18))
    }

    @Test
    fun buildSinkholeResponseNxdomain() {
        val rawQuery = DnsPacket.buildQuery("tracker.example.org", qType = DnsPacket.TYPE_A, id = 0x5566)
        val parsed = DnsPacket.parseQuery(rawQuery)!!
        val response = DnsPacket.buildSinkholeResponse(parsed, SinkholeMode.NXDOMAIN)

        assertEquals(0x5566, readUInt16(response, 0))
        val flags = readUInt16(response, 2)
        assertTrue("QR bit must be 1", (flags and 0x8000) != 0)
        assertEquals("RCODE must be 3 (NXDOMAIN)", 3, flags and 0x000F)
        assertEquals(0, readUInt16(response, 6)) // ANCOUNT=0
    }

    @Test
    fun sinkholeEngineExactAndSubdomainSuffixMatch() {
        val engine = DnsSinkholeEngine()
        engine.loadBlocklist(listOf("doubleclick.net", "analytics.example.com"))

        val exact = engine.isBlocked("doubleclick.net")
        assertTrue(exact.blocked)
        assertEquals("doubleclick.net", exact.matchedRule)

        val subdomain = engine.isBlocked("ad.doubleclick.net")
        assertTrue(subdomain.blocked)
        assertEquals("doubleclick.net", subdomain.matchedRule)

        val deepSubdomain = engine.isBlocked("a.b.c.doubleclick.net.")
        assertTrue(deepSubdomain.blocked)
        assertEquals("doubleclick.net", deepSubdomain.matchedRule)

        val unrelated = engine.isBlocked("example.com")
        assertFalse(unrelated.blocked)
        assertNull(unrelated.matchedRule)
    }

    @Test
    fun sinkholeEngineWhitelistPrecedenceOverBlocklist() {
        val engine = DnsSinkholeEngine()
        engine.loadBlocklist(listOf("doubleclick.net"))
        engine.setWhitelist(listOf("safe.doubleclick.net"))

        assertFalse(engine.isBlocked("safe.doubleclick.net").blocked)
        assertFalse(engine.isBlocked("sub.safe.doubleclick.net").blocked)
        assertTrue(engine.isBlocked("ad.doubleclick.net").blocked)
    }

    @Test
    fun sinkholeEngineDohBlockingToggle() {
        val engine = DnsSinkholeEngine()

        val disabled = engine.isBlocked("dns.google", blockDoh = false)
        assertFalse(disabled.blocked)
        assertFalse(disabled.isDohEndpoint)

        val enabled = engine.isBlocked("dns.google", blockDoh = true)
        assertTrue(enabled.blocked)
        assertTrue(enabled.isDohEndpoint)
        assertEquals("dns.google", enabled.matchedRule)
    }

    @Test
    fun buildQueryAndParseQueryRoundTripForHttps() {
        val raw = DnsPacket.buildQuery("cloudflare-dns.com", qType = DnsPacket.TYPE_HTTPS, id = 0x7788)
        val parsed = DnsPacket.parseQuery(raw)

        assertNotNull(parsed)
        parsed!!
        assertEquals(0x7788, parsed.header.id)
        assertEquals("cloudflare-dns.com", parsed.question.name)
        assertEquals(DnsPacket.TYPE_HTTPS, parsed.question.qType)
        assertEquals(DnsPacket.CLASS_IN, parsed.question.qClass)
    }

    @Test
    fun knownDohDomainsNotBlockedByDefault() {
        val engine = DnsSinkholeEngine()
        assertFalse(engine.isBlocked("dns.google").blocked)
        assertFalse(engine.isBlocked("cloudflare-dns.com").blocked)
        assertFalse(engine.isBlocked("dns.quad9.net").blocked)

        assertTrue(engine.isBlocked("dns.google", blockDoh = true).blocked)
        assertTrue(engine.isBlocked("cloudflare-dns.com", blockDoh = true).blocked)
        assertTrue(engine.isBlocked("dns.quad9.net", blockDoh = true).blocked)
    }

    @Test
    fun buildEmptyNoErrorResponseForHttpsAndSvcb() {
        for (qType in listOf(DnsPacket.TYPE_HTTPS, DnsPacket.TYPE_SVCB)) {
            val rawQuery = DnsPacket.buildQuery("www.google.com", qType = qType, id = 0x99AA)
            val parsed = DnsPacket.parseQuery(rawQuery)!!
            val response = DnsPacket.buildEmptyNoErrorResponse(parsed)

            assertEquals(0x99AA, readUInt16(response, 0))
            val flags = readUInt16(response, 2)
            assertTrue("QR bit must be 1", (flags and 0x8000) != 0)
            assertTrue("RA bit must be 1", (flags and 0x0080) != 0)
            assertEquals("RCODE must be 0 (NOERROR)", 0, flags and 0x000F)
            assertEquals(1, readUInt16(response, 4)) // QDCOUNT=1
            assertEquals(0, readUInt16(response, 6)) // ANCOUNT=0
            assertEquals(0, readUInt16(response, 8)) // NSCOUNT=0
            assertEquals(0, readUInt16(response, 10)) // ARCOUNT=0
            assertEquals(rawQuery.size, response.size)
            assertArrayEquals(
                rawQuery.copyOfRange(12, rawQuery.size),
                response.copyOfRange(12, response.size)
            )
        }
    }

    @Test
    fun extractResolvedAddresses_parsesAAndAaaaAndSkipsNonAddressRecords() {
        val rawQuery = DnsPacket.buildQuery("dual.example.com", qType = DnsPacket.TYPE_A, id = 0x1234)
        val response = java.io.ByteArrayOutputStream().apply {
            // Copy header (12 bytes) and question section
            write(rawQuery)
            // Answer 1: CNAME (type 5) pointing to pointer 0xC00C (2 bytes) - should be skipped
            write(byteArrayOf(0xC0.toByte(), 0x0C))
            write(byteArrayOf(0x00, 0x05)) // TYPE CNAME
            write(byteArrayOf(0x00, 0x01)) // CLASS IN
            write(byteArrayOf(0x00, 0x00, 0x00, 0x3C)) // TTL 60
            write(byteArrayOf(0x00, 0x02)) // RDLENGTH 2
            write(byteArrayOf(0xC0.toByte(), 0x0C)) // RDATA

            // Answer 2: A (type 1) -> 93.184.216.34
            write(byteArrayOf(0xC0.toByte(), 0x0C))
            write(byteArrayOf(0x00, 0x01)) // TYPE A
            write(byteArrayOf(0x00, 0x01)) // CLASS IN
            write(byteArrayOf(0x00, 0x00, 0x00, 0x3C)) // TTL 60
            write(byteArrayOf(0x00, 0x04)) // RDLENGTH 4
            write(byteArrayOf(93, 184.toByte(), 216.toByte(), 34))

            // Answer 3: AAAA (type 28) -> 2001:db8::1
            write(byteArrayOf(0xC0.toByte(), 0x0C))
            write(byteArrayOf(0x00, 0x1C)) // TYPE AAAA (28)
            write(byteArrayOf(0x00, 0x01)) // CLASS IN
            write(byteArrayOf(0x00, 0x00, 0x00, 0x3C)) // TTL 60
            write(byteArrayOf(0x00, 0x10)) // RDLENGTH 16
            write(
                byteArrayOf(
                    0x20, 0x01, 0x0d, 0xb8.toByte(), 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 1
                )
            )
        }.toByteArray()

        // Set QR=1 (0x8180) and ANCOUNT=3
        response[2] = 0x81.toByte()
        response[3] = 0x80.toByte()
        response[6] = 0x00
        response[7] = 0x03

        val extracted = DnsPacket.extractResolvedAddresses(response)
        assertNotNull(extracted)
        val (qName, addresses) = extracted!!
        assertEquals("dual.example.com", qName)
        assertEquals(
            listOf(
                InetAddress.getByName("93.184.216.34"),
                InetAddress.getByName("2001:db8::1")
            ),
            addresses
        )
    }

    @Test
    fun upstreamServers_ordersSystemDnsBeforeFallbackAndFiltersIpv6WhenDisabled() {
        val forwarderIpv6Disabled = DnsUpstreamForwarder(
            primaryDnsProvider = { "1.1.1.1" },
            fallbackDns = "8.8.8.8",
            systemDnsServersProvider = { listOf("192.168.1.1", "2001:4860:4860::8888") },
            ipv6EnabledProvider = { false }
        )
        assertEquals(
            listOf("1.1.1.1", "192.168.1.1", "8.8.8.8"),
            forwarderIpv6Disabled.upstreamServers()
        )

        val forwarderIpv6Enabled = DnsUpstreamForwarder(
            primaryDnsProvider = { "1.1.1.1" },
            fallbackDns = "8.8.8.8",
            systemDnsServersProvider = { listOf("192.168.1.1", "2001:4860:4860::8888") },
            ipv6EnabledProvider = { true }
        )
        val serversWithIpv6 = forwarderIpv6Enabled.upstreamServers()
        assertTrue(serversWithIpv6.indexOf("192.168.1.1") < serversWithIpv6.indexOf("8.8.8.8"))
        assertTrue(serversWithIpv6.contains("2001:4860:4860::8888"))
        assertTrue(serversWithIpv6.any { it.contains(":") })
    }
}
