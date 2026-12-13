package com.pourdata.app.cloudflare

import com.pourdata.app.proxy.TlsClientHelloInspector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

class BypassAndPinningTest {

    @Test
    fun `CloudflareBypassDetector detects cloudflare cookies and paths and hosts`() {
        val detector = CloudflareBypassDetector()

        assertTrue(detector.hasCloudflareCookie("session=abc; __cf_bm=xyz"))
        assertTrue(detector.hasCloudflareCookie("cf_clearance=token123"))
        assertTrue(detector.hasCloudflareCookie("cf_chl_2=1"))
        assertFalse(detector.hasCloudflareCookie("session=abc; theme=dark"))

        assertTrue(detector.shouldBypassRequest("challenges.cloudflare.com", "/", emptyMap()))
        assertTrue(detector.shouldBypassRequest("dash.cloudflare.com", "/login", emptyMap()))
        assertTrue(detector.shouldBypassRequest("example.com", "/cdn-cgi/challenge-platform/h/b", emptyMap()))
        assertTrue(
            detector.shouldBypassRequest(
                "example.com",
                "/api",
                mapOf("Cookie" to "cf_clearance=abc")
            )
        )
    }

    @Test
    fun `CloudflareBypassDetector caches cf-mitigated and 403 503 responses in LRU`() {
        val detector = CloudflareBypassDetector(maxCacheSize = 16)

        val mitigated = detector.inspectResponse(
            host = "protected.example.com",
            statusCode = 403,
            responseHeaders = mapOf("cf-mitigated" to listOf("challenge"))
        )
        assertTrue(mitigated)
        assertTrue(detector.isCachedBypassHost("protected.example.com"))
        assertTrue(detector.shouldBypassRequest("protected.example.com", "/", emptyMap()))

        val challenge503 = detector.inspectResponse(
            host = "another.example.com",
            statusCode = 503,
            responseHeaders = mapOf(
                "server" to listOf("cloudflare"),
                "cf-ray" to listOf("123456-SJC")
            )
        )
        assertTrue(challenge503)
        assertTrue(detector.isCachedBypassHost("another.example.com"))
    }

    @Test
    fun `CloudflareBypassDetector never bypasses cdnjs cloudflare com`() {
        val detector = CloudflareBypassDetector()

        detector.inspectResponse(
            host = "cdnjs.cloudflare.com",
            statusCode = 403,
            responseHeaders = mapOf(
                "cf-mitigated" to listOf("challenge"),
                "server" to listOf("cloudflare"),
                "cf-ray" to listOf("999999-LAX")
            )
        )

        assertFalse(detector.isCachedBypassHost("cdnjs.cloudflare.com"))
        assertFalse(
            detector.shouldBypassRequest(
                "cdnjs.cloudflare.com",
                "/ajax/libs/jquery/3.7.1/jquery.min.js",
                emptyMap()
            )
        )
    }

    @Test
    fun `CertPinningBypassManager handles alerts RST auto-bypass default apps and streaming MIME`() {
        val manager = CertPinningBypassManager()

        assertTrue(manager.isPinningTlsAlert(CertPinningBypassManager.ALERT_BAD_CERTIFICATE)) // 42
        assertTrue(manager.isPinningTlsAlert(CertPinningBypassManager.ALERT_CERTIFICATE_UNKNOWN)) // 46
        assertTrue(manager.isPinningTlsAlert(CertPinningBypassManager.ALERT_UNKNOWN_CA)) // 48
        assertFalse(manager.isPinningTlsAlert(0))

        assertTrue(manager.isDefaultBypassApp("com.google.android.gms"))
        assertTrue(manager.isDefaultBypassApp("app.revanced.android.gms"))
        assertTrue(manager.isDefaultBypassApp("app.morphe.android.apps.youtube.music"))
        assertTrue(manager.isDefaultBypassApp("com.reddit.frontpage"))
        assertFalse(manager.isAutoPinRecordingAllowed("org.chromium.chrome", caTrustConfirmed = true))
        assertTrue(manager.shouldBypassTls("com.google.android.gms", "anything.example.com"))
        assertFalse(manager.shouldBypassTls("com.example.app", "api.example.com"))

        manager.recordImmediateClientRstAfterServerHello("com.example.app", "api.example.com")
        assertTrue(manager.shouldBypassTls("com.example.app", "api.example.com"))
        assertFalse(manager.shouldBypassTls("com.other.app", "api.example.com"))

        assertTrue(manager.isStreamingMedia("video/mp4"))
        assertTrue(manager.isStreamingMedia("audio/mpeg"))
        assertTrue(manager.isStreamingMedia("application/vnd.apple.mpegurl"))
        assertTrue(manager.isStreamingMedia("application/octet-stream", "bytes=0-1023"))
        assertFalse(manager.isStreamingMedia("application/json"))
    }

    @Test
    fun `TlsClientHelloInspector parses synthetic ClientHello SNI and TLS alert byte`() {
        val clientHello = buildSyntheticClientHello("api.github.com")
        val info = TlsClientHelloInspector.inspectClientHello(clientHello)

        assertTrue(info.isTls)
        assertEquals("api.github.com", info.sniHostname)

        val tlsAlertPacket = byteArrayOf(
            0x15, 0x03, 0x03, 0x00, 0x02, // TLS Alert record header
            0x02, // Fatal
            48    // unknown_ca
        )
        assertEquals(48, TlsClientHelloInspector.parseTlsAlertDescription(tlsAlertPacket))
    }

    private fun buildSyntheticClientHello(hostname: String): ByteArray {
        val hostBytes = hostname.toByteArray(StandardCharsets.US_ASCII)

        // SNI extension (type 0x0000)
        val sniEntryLen = 1 + 2 + hostBytes.size
        val sniListLen = sniEntryLen
        val sniExtDataLen = 2 + sniListLen
        val sniExt = ByteArrayOutputStream().apply {
            write(0x00); write(0x00) // extension type: server_name
            write((sniExtDataLen shr 8) and 0xFF); write(sniExtDataLen and 0xFF)
            write((sniListLen shr 8) and 0xFF); write(sniListLen and 0xFF)
            write(0x00) // host_name type
            write((hostBytes.size shr 8) and 0xFF); write(hostBytes.size and 0xFF)
            write(hostBytes)
        }.toByteArray()

        // ClientHello body
        val body = ByteArrayOutputStream().apply {
            write(0x03); write(0x03) // TLS 1.2
            write(ByteArray(32))     // Random
            write(0x00)              // Session ID length = 0
            write(0x00); write(0x02) // Cipher suites length = 2
            write(0x13); write(0x01) // TLS_AES_128_GCM_SHA256
            write(0x01); write(0x00) // Compression methods length = 1, null
            write((sniExt.size shr 8) and 0xFF); write(sniExt.size and 0xFF)
            write(sniExt)
        }.toByteArray()

        // Handshake header (type 0x01 = ClientHello, 3-byte length)
        val handshake = ByteArrayOutputStream().apply {
            write(0x01)
            write((body.size shr 16) and 0xFF)
            write((body.size shr 8) and 0xFF)
            write(body.size and 0xFF)
            write(body)
        }.toByteArray()

        // TLS record header (type 0x16 = Handshake, version 0x0301, 2-byte length)
        return ByteArrayOutputStream().apply {
            write(0x16)
            write(0x03); write(0x01)
            write((handshake.size shr 8) and 0xFF)
            write(handshake.size and 0xFF)
            write(handshake)
        }.toByteArray()
    }
}
