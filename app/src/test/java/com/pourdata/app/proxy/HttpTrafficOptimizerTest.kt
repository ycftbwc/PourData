package com.pourdata.app.proxy

import com.pourdata.app.cloudflare.CertPinningBypassManager
import com.pourdata.app.cloudflare.CloudflareBypassDetector
import com.pourdata.app.data.AppSettings
import com.pourdata.app.localcdn.AssetProvider
import com.pourdata.app.localcdn.LocalCdnEngine
import com.pourdata.app.rules.WebFontFilter
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import kotlin.concurrent.thread

class HttpTrafficOptimizerTest {

    private class FakeTrafficStatsSink : TrafficStatsSink {
        var totalRequests: Long = 0L
        var localCdnHits: Long = 0L
        val events: MutableList<String> = mutableListOf()

        override fun recordEvent(
            appPackage: String,
            host: String,
            path: String,
            action: String,
            reason: String,
            bytesSaved: Long,
            latencySavedMs: Long,
            trackersDelta: Long,
            localCdnDelta: Long,
            fontsDelta: Long,
            paramsDelta: Long,
            cacheDelta: Long,
            requestsDelta: Long,
            headersDelta: Long
        ) {
            totalRequests += requestsDelta
            localCdnHits += localCdnDelta
            events.add("$action:$host$path")
        }

        override fun recordBypassHost(
            type: String,
            host: String,
            appPackage: String,
            reason: String
        ) {
            events.add("BYPASS:$type:$host")
        }
    }

    private val tempDirs = mutableListOf<File>()

    @After
    fun tearDown() {
        tempDirs.forEach { it.deleteRecursively() }
        tempDirs.clear()
    }

    private fun createOptimizer(
        cdnAssets: Map<String, ByteArray> = emptyMap(),
        settings: AppSettings = AppSettings()
    ): Pair<HttpTrafficOptimizer, FakeTrafficStatsSink> {
        val cacheDir = Files.createTempDirectory("pourdata_cache_test").toFile()
        tempDirs.add(cacheDir)
        val statsSink = FakeTrafficStatsSink()
        val cdnEngine = LocalCdnEngine(
            AssetProvider { path -> cdnAssets[path] }
        )
        val optimizer = HttpTrafficOptimizer(
            cloudflareBypassDetector = CloudflareBypassDetector(),
            certPinningBypassManager = CertPinningBypassManager(),
            localCdnEngine = cdnEngine,
            webFontFilter = WebFontFilter(),
            responseCache = LocalResponseCache(cacheDir),
            settingsProvider = { settings },
            statsSink = statsSink,
            protectSocket = { true }
        )
        return optimizer to statsSink
    }

    @Test
    fun `stripCdnIntegrityAttributes removes integrity and crossorigin only on CDN tags`() {
        val (optimizer, _) = createOptimizer()
        val html = """
            <html><head>
            <script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js" integrity="sha512-abc" crossorigin="anonymous"></script>
            <script src="https://example.com/app.js" integrity="sha256-xyz" crossorigin="anonymous"></script>
            </head></html>
        """.trimIndent()
        val result = optimizer.stripCdnIntegrityAttributes(html, setOf("cdnjs.cloudflare.com"))
        assertFalse(result.contains("sha512-abc"))
        assertTrue(result.contains("sha256-xyz"))
    }

    @Test
    fun `localCdn GET HEAD OPTIONS and keep-alive multi-request sequence`() {
        val jsBytes = "console.log('jquery');".toByteArray(StandardCharsets.UTF_8)
        val (optimizer, statsSink) = createOptimizer(
            mapOf("localcdn/jquery-3.7.1.min.js" to jsBytes)
        )

        val requests = buildString {
            append("OPTIONS /ajax/libs/jquery/3.7.1/jquery.min.js HTTP/1.1\r\nHost: cdnjs.cloudflare.com\r\n\r\n")
            append("HEAD /ajax/libs/jquery/3.7.1/jquery.min.js HTTP/1.1\r\nHost: cdnjs.cloudflare.com\r\n\r\n")
            append("GET /ajax/libs/jquery/3.7.1/jquery.min.js HTTP/1.1\r\nHost: cdnjs.cloudflare.com\r\nConnection: close\r\n\r\n")
        }.toByteArray(StandardCharsets.ISO_8859_1)

        val out = ByteArrayOutputStream()
        val count = optimizer.handleHttpSession(
            clientIn = ByteArrayInputStream(requests),
            clientOut = out,
            targetHost = "cdnjs.cloudflare.com",
            targetPort = 443,
            isTls = true,
            appPackage = "com.example.browser"
        )

        assertEquals(3, count)
        val responseText = out.toString(StandardCharsets.ISO_8859_1.name())
        assertTrue(responseText.contains("HTTP/1.1 204 No Content"))
        assertTrue(responseText.contains("X-LocalCDN: 1"))
        assertTrue(responseText.contains("Cache-Control: no-cache"))
        assertTrue(responseText.contains("Access-Control-Allow-Origin: *"))
        assertTrue(responseText.contains("console.log('jquery');"))
        assertEquals(3L, statsSink.totalRequests)
        assertEquals(3L, statsSink.localCdnHits)
    }

    @Test
    fun `HEAD 204 304 and gzipped HTML SRI stripping over loopback upstream`() {
        val (optimizer, _) = createOptimizer()
        val html = "<script src=\"https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js\" integrity=\"sha512-123\" crossorigin=\"anonymous\"></script>"
        val gzipOut = ByteArrayOutputStream()
        GZIPOutputStream(gzipOut).use { it.write(html.toByteArray(StandardCharsets.UTF_8)) }
        val gzippedHtml = gzipOut.toByteArray()

        val server = ServerSocket(0)
        val serverThread = thread {
            repeat(3) { idx ->
                server.accept().use { sock ->
                    val inp = sock.getInputStream()
                    val buf = ByteArray(4096)
                    inp.read(buf)
                    val out = sock.getOutputStream()
                    when (idx) {
                        0 -> out.write("HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n".toByteArray())
                        1 -> out.write("HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n".toByteArray())
                        else -> {
                            out.write(
                                ("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nContent-Length: ${gzippedHtml.size}\r\n\r\n")
                                    .toByteArray()
                            )
                            out.write(gzippedHtml)
                        }
                    }
                    out.flush()
                }
            }
        }

        val clientReqs = buildString {
            append("HEAD /head HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            append("GET /notmod HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            append("GET /page HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
        }.toByteArray(StandardCharsets.ISO_8859_1)

        val clientOut = ByteArrayOutputStream()
        val count = optimizer.handleHttpSession(
            clientIn = ByteArrayInputStream(clientReqs),
            clientOut = clientOut,
            targetHost = "127.0.0.1",
            targetPort = server.localPort,
            isTls = false,
            appPackage = "com.example.browser"
        )
        serverThread.join(3000)
        server.close()

        assertEquals(3, count)
        val raw = clientOut.toByteArray()
        val rawStr = String(raw, StandardCharsets.ISO_8859_1)
        assertTrue(rawStr.contains("HTTP/1.1 304 Not Modified"))
        val lastHeaderEnd = rawStr.lastIndexOf("\r\n\r\n")
        assertTrue(lastHeaderEnd > 0)
        val bodyBytes = raw.copyOfRange(lastHeaderEnd + 4, raw.size)
        val decompressed = GZIPInputStream(ByteArrayInputStream(bodyBytes)).use {
            String(it.readBytes(), StandardCharsets.UTF_8)
        }
        assertFalse(decompressed.contains("integrity="))
        assertFalse(decompressed.contains("crossorigin="))
    }
}
