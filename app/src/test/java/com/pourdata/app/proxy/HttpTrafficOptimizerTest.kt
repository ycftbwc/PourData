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
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import kotlin.concurrent.thread

class HttpTrafficOptimizerTest {

    private class FakeTrafficStatsSink : TrafficStatsSink {
        var totalRequests: Long = 0L
        var localCdnHits: Long = 0L
        var trackersBlocked: Long = 0L
        var totalBytesSaved: Long = 0L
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
            trackersBlocked += trackersDelta
            totalBytesSaved += bytesSaved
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
        settings: AppSettings = AppSettings(),
        isHostBlocked: (String) -> Boolean = { false },
        protectSocket: (java.net.Socket) -> Boolean = { true },
        resolveAlternateIps: (String) -> List<InetAddress> = { emptyList() }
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
            protectSocket = protectSocket,
            resolveAlternateIps = resolveAlternateIps,
            isHostBlocked = isHostBlocked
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

    @Test
    fun `chunked response with trailers is read cleanly and followed by next keep-alive request`() {
        val (optimizer, _) = createOptimizer()
        val server = ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"))
        val serverThread = Thread {
            server.use { ss ->
                ss.accept().use { s ->
                    val inp = s.getInputStream().bufferedReader(StandardCharsets.ISO_8859_1)
                    while (true) {
                        val line = inp.readLine() ?: break
                        if (line.isEmpty()) break
                    }
                    val resp = buildString {
                        append("HTTP/1.1 200 OK\r\n")
                        append("Transfer-Encoding: chunked\r\n")
                        append("Connection: close\r\n\r\n")
                        append("5\r\nhello\r\n")
                        append("0\r\n")
                        append("X-Checksum: abc123\r\n")
                        append("X-Extra: trailer\r\n")
                        append("\r\n")
                    }
                    s.getOutputStream().write(resp.toByteArray(StandardCharsets.ISO_8859_1))
                    s.getOutputStream().flush()
                }
                ss.accept().use { s ->
                    val inp = s.getInputStream().bufferedReader(StandardCharsets.ISO_8859_1)
                    while (true) {
                        val line = inp.readLine() ?: break
                        if (line.isEmpty()) break
                    }
                    val resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    s.getOutputStream().write(resp.toByteArray(StandardCharsets.ISO_8859_1))
                    s.getOutputStream().flush()
                }
            }
        }
        serverThread.start()

        val requests = buildString {
            append("GET /chunked HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            append("GET /next HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        }.toByteArray(StandardCharsets.ISO_8859_1)
        val clientOut = ByteArrayOutputStream()

        val count = optimizer.handleHttpSession(
            clientIn = ByteArrayInputStream(requests),
            clientOut = clientOut,
            targetHost = "127.0.0.1",
            targetPort = server.localPort,
            isTls = false,
            appPackage = "com.example.test"
        )
        serverThread.join(3000)

        assertEquals(2, count)
        val rawStr = String(clientOut.toByteArray(), StandardCharsets.ISO_8859_1)
        assertTrue(rawStr.contains("hello"))
        assertTrue(rawStr.contains("HTTP/1.1 204 No Content"))
    }

    @Test
    fun `upstream failure before response writes 502 Bad Gateway`() {
        val (optimizer, _) = createOptimizer()
        val closedServer = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val unusedPort = closedServer.localPort
        closedServer.close()

        val requests = "GET /fail HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            .toByteArray(StandardCharsets.ISO_8859_1)
        val clientOut = ByteArrayOutputStream()

        val count = optimizer.handleHttpSession(
            clientIn = ByteArrayInputStream(requests),
            clientOut = clientOut,
            targetHost = "127.0.0.1",
            targetPort = unusedPort,
            isTls = false,
            appPackage = "com.example.test"
        )

        assertEquals(1, count)
        val rawStr = String(clientOut.toByteArray(), StandardCharsets.ISO_8859_1)
        assertTrue(rawStr.contains("HTTP/1.1 502 Bad Gateway"))
    }

    @Test
    fun `strips Alt-Svc response header when dropQuicInDeepMode is true`() {
        val (optimizer, _) = createOptimizer(
            settings = AppSettings(dropQuicInDeepMode = true, localResponseCacheEnabled = false)
        )
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val serverThread = Thread {
            server.accept().use { s ->
                val reader = s.getInputStream().bufferedReader(StandardCharsets.ISO_8859_1)
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line.isEmpty()) break
                }
                val resp = ("HTTP/1.1 200 OK\r\n" +
                    "Content-Length: 2\r\n" +
                    "Alt-Svc: h3=\":443\"; ma=86400\r\n" +
                    "Connection: close\r\n\r\nOK").toByteArray(StandardCharsets.ISO_8859_1)
                s.getOutputStream().write(resp)
                s.getOutputStream().flush()
            }
        }
        serverThread.start()

        val requests = "GET /quic HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            .toByteArray(StandardCharsets.ISO_8859_1)
        val clientOut = ByteArrayOutputStream()
        val count = optimizer.handleHttpSession(
            clientIn = ByteArrayInputStream(requests),
            clientOut = clientOut,
            targetHost = "127.0.0.1",
            targetPort = port,
            isTls = false,
            appPackage = "com.example.test"
        )
        serverThread.join(2000)
        server.close()

        assertEquals(1, count)
        val rawStr = String(clientOut.toByteArray(), StandardCharsets.ISO_8859_1)
        assertTrue(rawStr.contains("HTTP/1.1 200 OK"))
        assertTrue(!rawStr.contains("Alt-Svc", ignoreCase = true))
    }

    @Test
    fun `TlsClientHelloInspector shouldBypassAlpn bypasses h2-only and allows http11`() {
        assertTrue(TlsClientHelloInspector.shouldBypassAlpn(listOf("h2")))
        assertTrue(TlsClientHelloInspector.shouldBypassAlpn(listOf("grpc")))
        assertFalse(TlsClientHelloInspector.shouldBypassAlpn(listOf("h2", "http/1.1")))
        assertFalse(TlsClientHelloInspector.shouldBypassAlpn(listOf("http/1.1")))
        assertFalse(TlsClientHelloInspector.shouldBypassAlpn(emptyList()))
    }

    @Test
    fun `isWebSocketOrUpgradeRequest detects websocket upgrade and preserves Upgrade headers on 101`() {
        assertTrue(
            HttpTrafficOptimizer.isWebSocketOrUpgradeRequest(
                mapOf("Connection" to "Upgrade", "Upgrade" to "websocket")
            )
        )
        assertFalse(
            HttpTrafficOptimizer.isWebSocketOrUpgradeRequest(
                mapOf("Connection" to "keep-alive")
            )
        )

        val (optimizer, _) = createOptimizer(
            settings = AppSettings(localResponseCacheEnabled = false)
        )
        var capturedRequestHeaders = ""
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val serverThread = Thread {
            server.accept().use { s ->
                val inp = s.getInputStream()
                val reqBuf = ByteArrayOutputStream()
                while (true) {
                    val b = inp.read()
                    if (b == -1) break
                    reqBuf.write(b)
                    val cur = reqBuf.toString(StandardCharsets.ISO_8859_1.name())
                    if (cur.endsWith("\r\n\r\n")) {
                        capturedRequestHeaders = cur
                        break
                    }
                }
                val out = s.getOutputStream()
                out.write(
                    ("HTTP/1.1 101 Switching Protocols\r\n" +
                        "Upgrade: websocket\r\n" +
                        "Connection: Upgrade\r\n\r\n" +
                        "WS-PONG").toByteArray(StandardCharsets.ISO_8859_1)
                )
                out.flush()
            }
        }
        serverThread.start()

        val wsReq = ("GET /ws HTTP/1.1\r\n" +
            "Host: 127.0.0.1\r\n" +
            "Connection: Upgrade\r\n" +
            "Upgrade: websocket\r\n\r\n").toByteArray(StandardCharsets.ISO_8859_1)
        val clientOut = ByteArrayOutputStream()
        val count = optimizer.handleHttpSession(
            clientIn = ByteArrayInputStream(wsReq),
            clientOut = clientOut,
            targetHost = "127.0.0.1",
            targetPort = port,
            isTls = false,
            appPackage = "com.example.test"
        )
        serverThread.join(2000)
        server.close()

        assertEquals(1, count)
        assertTrue(capturedRequestHeaders.contains("Connection: Upgrade", ignoreCase = true))
        assertTrue(capturedRequestHeaders.contains("Upgrade: websocket", ignoreCase = true))
        assertFalse(capturedRequestHeaders.contains("Connection: close", ignoreCase = true))
        val rawResp = String(clientOut.toByteArray(), StandardCharsets.ISO_8859_1)
        assertTrue(rawResp.contains("HTTP/1.1 101 Switching Protocols"))
        assertTrue(rawResp.contains("WS-PONG"))
    }

    @Test
    fun `CertPinningBypassManager blocks auto pin recording when CA unverified or browser or unknown`() {
        val manager = CertPinningBypassManager()
        assertFalse(manager.isAutoPinRecordingAllowed("com.example.app", caTrustConfirmed = false))
        assertFalse(manager.isAutoPinRecordingAllowed("unknown", caTrustConfirmed = true))
        assertFalse(manager.isAutoPinRecordingAllowed("*", caTrustConfirmed = true))
        assertFalse(manager.isAutoPinRecordingAllowed("com.android.chrome", caTrustConfirmed = true))
        assertTrue(manager.isAutoPinRecordingAllowed("com.example.app", caTrustConfirmed = true))
    }

    @Test
    fun `100 Continue interim response does not abort reading 200 OK body`() {
        val (optimizer, _) = createOptimizer()
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val serverThread = thread {
            server.accept().use { s ->
                val inp = s.getInputStream()
                val reqBuf = ByteArrayOutputStream()
                while (true) {
                    val b = inp.read()
                    if (b == -1) break
                    reqBuf.write(b)
                    if (reqBuf.toString(StandardCharsets.ISO_8859_1.name()).endsWith("\r\n\r\n")) {
                        break
                    }
                }
                val out = s.getOutputStream()
                out.write(
                    ("HTTP/1.1 100 Continue\r\n\r\n" +
                        "HTTP/1.1 200 OK\r\n" +
                        "Content-Length: 5\r\n" +
                        "Connection: close\r\n\r\n" +
                        "HELLO").toByteArray(StandardCharsets.ISO_8859_1)
                )
                out.flush()
            }
        }

        val req = ("POST /upload HTTP/1.1\r\n" +
            "Host: 127.0.0.1\r\n" +
            "Expect: 100-continue\r\n" +
            "Content-Length: 0\r\n" +
            "Connection: close\r\n\r\n").toByteArray(StandardCharsets.ISO_8859_1)
        val clientOut = ByteArrayOutputStream()
        val count = optimizer.handleHttpSession(
            clientIn = ByteArrayInputStream(req),
            clientOut = clientOut,
            targetHost = "127.0.0.1",
            targetPort = port,
            isTls = false,
            appPackage = "com.example.test"
        )
        serverThread.join(2000)
        server.close()

        assertEquals(1, count)
        val rawResp = String(clientOut.toByteArray(), StandardCharsets.ISO_8859_1)
        assertTrue(rawResp.contains("HTTP/1.1 200 OK"))
        assertTrue(rawResp.endsWith("HELLO"))
    }

    @Test
    fun `resolveAlternateIps fallback succeeds when primary upstreamIp is unreachable`() {
        val cacheDir = Files.createTempDirectory("pourdata_cache_fallback_test").toFile()
        tempDirs.add(cacheDir)
        val statsSink = FakeTrafficStatsSink()
        val optimizer = HttpTrafficOptimizer(
            cloudflareBypassDetector = CloudflareBypassDetector(),
            certPinningBypassManager = CertPinningBypassManager(),
            localCdnEngine = LocalCdnEngine(AssetProvider { null }),
            webFontFilter = WebFontFilter(),
            responseCache = LocalResponseCache(cacheDir),
            settingsProvider = { AppSettings() },
            statsSink = statsSink,
            protectSocket = { true },
            resolveAlternateIps = { listOf(InetAddress.getByName("127.0.0.1")) }
        )

        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val serverThread = thread {
            server.accept().use { s ->
                val inp = s.getInputStream()
                val reqBuf = ByteArrayOutputStream()
                while (true) {
                    val b = inp.read()
                    if (b == -1) break
                    reqBuf.write(b)
                    if (reqBuf.toString(StandardCharsets.ISO_8859_1.name()).endsWith("\r\n\r\n")) {
                        break
                    }
                }
                val out = s.getOutputStream()
                out.write(
                    ("HTTP/1.1 200 OK\r\n" +
                        "Content-Length: 2\r\n" +
                        "Connection: close\r\n\r\n" +
                        "OK").toByteArray(StandardCharsets.ISO_8859_1)
                )
                out.flush()
            }
        }

        val req = ("GET /hello HTTP/1.1\r\n" +
            "Host: example.com\r\n" +
            "Connection: close\r\n\r\n").toByteArray(StandardCharsets.ISO_8859_1)
        val clientOut = ByteArrayOutputStream()
        val count = optimizer.handleHttpSession(
            clientIn = ByteArrayInputStream(req),
            clientOut = clientOut,
            targetHost = "example.com",
            targetPort = port,
            isTls = false,
            appPackage = "com.example.test",
            upstreamIp = "127.0.0.2"
        )
        serverThread.join(2000)
        server.close()

        assertEquals(1, count)
        val rawResp = String(clientOut.toByteArray(), StandardCharsets.ISO_8859_1)
        assertTrue(rawResp.contains("HTTP/1.1 200 OK"))
        assertTrue(rawResp.endsWith("OK"))
    }

    @Test
    fun `protectSocket returning false writes 502 Bad Gateway and records PROXY_ERROR`() {
        val cacheDir = Files.createTempDirectory("pourdata_cache_protect").toFile()
        tempDirs.add(cacheDir)
        val statsSink = FakeTrafficStatsSink()
        val optimizer = HttpTrafficOptimizer(
            cloudflareBypassDetector = CloudflareBypassDetector(),
            certPinningBypassManager = CertPinningBypassManager(),
            localCdnEngine = LocalCdnEngine(AssetProvider { null }),
            webFontFilter = WebFontFilter(),
            responseCache = LocalResponseCache(cacheDir),
            settingsProvider = { AppSettings() },
            statsSink = statsSink,
            protectSocket = { false }
        )

        val req = ("GET /test HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .toByteArray(StandardCharsets.ISO_8859_1)
        val clientOut = ByteArrayOutputStream()
        val count = optimizer.handleHttpSession(
            clientIn = ByteArrayInputStream(req),
            clientOut = clientOut,
            targetHost = "example.com",
            targetPort = 80,
            isTls = false,
            appPackage = "com.example.test",
            upstreamIp = "127.0.0.1"
        )

        assertEquals(1, count)
        val rawResp = String(clientOut.toByteArray(), StandardCharsets.ISO_8859_1)
        assertTrue(rawResp.startsWith("HTTP/1.1 502 Bad Gateway"))
        assertTrue(statsSink.events.any { it.startsWith("PROXY_ERROR:example.com") })
    }

    @Test
    fun `upstream closing before response headers writes 502 Bad Gateway and records PROXY_ERROR`() {
        val (optimizer, statsSink) = createOptimizer()
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val serverThread = thread(start = true) {
            server.accept().use {
                // Close immediately without sending any response bytes
            }
        }

        val req = ("GET /empty HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .toByteArray(StandardCharsets.ISO_8859_1)
        val clientOut = ByteArrayOutputStream()
        val count = optimizer.handleHttpSession(
            clientIn = ByteArrayInputStream(req),
            clientOut = clientOut,
            targetHost = "example.com",
            targetPort = port,
            isTls = false,
            appPackage = "com.example.test",
            upstreamIp = "127.0.0.1"
        )
        serverThread.join(2000)
        server.close()

        assertEquals(1, count)
        val rawResp = String(clientOut.toByteArray(), StandardCharsets.ISO_8859_1)
        assertTrue(rawResp.startsWith("HTTP/1.1 502 Bad Gateway"))
        assertTrue(statsSink.events.any { it.startsWith("PROXY_ERROR:example.com") })
    }

    @Test
    fun `oversized headers return 431, malformed returns 400, leading CRLF before GET succeeds`() {
        val (optimizer431, stats431) = createOptimizer()
        val hugeHeader = "X-Big: " + "a".repeat(260 * 1024)
        val req431 = ("GET / HTTP/1.1\r\nHost: example.com\r\n$hugeHeader\r\n\r\n")
            .toByteArray(StandardCharsets.ISO_8859_1)
        val out431 = ByteArrayOutputStream()
        val count431 = optimizer431.handleHttpSession(
            clientIn = ByteArrayInputStream(req431),
            clientOut = out431,
            targetHost = "example.com",
            targetPort = 80,
            isTls = false,
            appPackage = "com.example.test"
        )
        assertEquals(0, count431)
        assertTrue(String(out431.toByteArray(), StandardCharsets.ISO_8859_1).startsWith("HTTP/1.1 431"))
        assertTrue(stats431.events.any { it.startsWith("PROXY_ERROR:example.com") })

        val (optimizer400, stats400) = createOptimizer()
        val req400 = ("BADREQUESTLINE\r\nHost: example.com\r\n\r\n")
            .toByteArray(StandardCharsets.ISO_8859_1)
        val out400 = ByteArrayOutputStream()
        val count400 = optimizer400.handleHttpSession(
            clientIn = ByteArrayInputStream(req400),
            clientOut = out400,
            targetHost = "example.com",
            targetPort = 80,
            isTls = false,
            appPackage = "com.example.test"
        )
        assertEquals(0, count400)
        assertTrue(String(out400.toByteArray(), StandardCharsets.ISO_8859_1).startsWith("HTTP/1.1 400 Bad Request"))
        assertTrue(stats400.events.any { it.startsWith("PROXY_ERROR:example.com") })

        val jsBytes = "console.log('ok');".toByteArray(StandardCharsets.UTF_8)
        val (optimizerLead, statsLead) = createOptimizer(mapOf("localcdn/jquery-3.7.1.min.js" to jsBytes))
        val reqLead = ("\r\nGET /ajax/libs/jquery/3.7.1/jquery.min.js HTTP/1.1\r\nHost: cdnjs.cloudflare.com\r\nConnection: close\r\n\r\n")
            .toByteArray(StandardCharsets.ISO_8859_1)
        val outLead = ByteArrayOutputStream()
        val countLead = optimizerLead.handleHttpSession(
            clientIn = ByteArrayInputStream(reqLead),
            clientOut = outLead,
            targetHost = "cdnjs.cloudflare.com",
            targetPort = 443,
            isTls = true,
            appPackage = "com.example.test"
        )
        assertEquals(1, countLead)
        assertTrue(String(outLead.toByteArray(), StandardCharsets.ISO_8859_1).startsWith("HTTP/1.1 200 OK"))
        assertEquals(1L, statsLead.localCdnHits)
    }

    @Test
    fun `parseHostFromHeader handles IPv6 bracketed hosts and standard host-port`() {
        assertEquals("2001:db8::1", HttpTrafficOptimizer.parseHostFromHeader("[2001:db8::1]:8443"))
        assertEquals("2001:db8::1", HttpTrafficOptimizer.parseHostFromHeader("[2001:db8::1]"))
        assertEquals("example.com", HttpTrafficOptimizer.parseHostFromHeader("example.com:8443"))
        assertEquals("example.com", HttpTrafficOptimizer.parseHostFromHeader("example.com"))
    }
    @Test
    fun `chunked GET response is cached and updates LocalResponseCache sizeBytesFlow`() {
        val cacheDir = Files.createTempDirectory("pourdata_cache_chunked_test").toFile()
        tempDirs.add(cacheDir)
        val responseCache = LocalResponseCache(cacheDir)
        assertEquals(0L, responseCache.sizeBytesFlow.value)
        val statsSink = FakeTrafficStatsSink()
        val optimizer = HttpTrafficOptimizer(
            cloudflareBypassDetector = CloudflareBypassDetector(),
            certPinningBypassManager = CertPinningBypassManager(),
            localCdnEngine = LocalCdnEngine(AssetProvider { null }),
            webFontFilter = WebFontFilter(),
            responseCache = responseCache,
            settingsProvider = { AppSettings(localResponseCacheEnabled = true) },
            statsSink = statsSink,
            protectSocket = { true }
        )

        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val serverThread = thread(start = true) {
            server.accept().use { s ->
                val inp = s.getInputStream()
                val reqBuf = ByteArrayOutputStream()
                while (true) {
                    val b = inp.read()
                    if (b == -1) break
                    reqBuf.write(b)
                    if (reqBuf.toString(StandardCharsets.ISO_8859_1.name()).endsWith("\r\n\r\n")) break
                }
                s.getOutputStream().write(
                    ("HTTP/1.1 200 OK\r\n" +
                        "Content-Type: text/css; charset=utf-8\r\n" +
                        "Transfer-Encoding: chunked\r\n" +
                        "Cache-Control: public, max-age=3600\r\n" +
                        "Connection: close\r\n\r\n" +
                        "c\r\nbody{a:1}\n!\r\n" +
                        "0\r\n\r\n").toByteArray(StandardCharsets.ISO_8859_1)
                )
                s.getOutputStream().flush()
            }
        }

        val req = ("GET /style.css HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .toByteArray(StandardCharsets.ISO_8859_1)
        val out1 = ByteArrayOutputStream()
        optimizer.handleHttpSession(ByteArrayInputStream(req), out1, "127.0.0.1", port, false, "com.example.test")
        serverThread.join(2_000)
        server.close()

        assertTrue(responseCache.sizeBytesFlow.value > 0L)
        assertTrue(String(out1.toByteArray(), StandardCharsets.ISO_8859_1).contains("body{a:1}"))

        val out2 = ByteArrayOutputStream()
        optimizer.handleHttpSession(ByteArrayInputStream(req), out2, "127.0.0.1", 1, false, "com.example.test")
        val resp2 = String(out2.toByteArray(), StandardCharsets.ISO_8859_1)
        assertTrue(resp2.contains("X-PourData-Cache: HIT"))
        assertTrue(resp2.contains("body{a:1}"))
    }

    @Test
    fun `chunked POST request replaces Transfer-Encoding with Content-Length upstream`() {
        val (optimizer, _) = createOptimizer()
        val captured = ByteArrayOutputStream()
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val serverThread = thread(start = true) {
            server.accept().use { s ->
                val inp = s.getInputStream()
                val buf = ByteArray(4096)
                val headersAndBody = ByteArrayOutputStream()
                while (true) {
                    val n = inp.read(buf)
                    if (n <= 0) break
                    headersAndBody.write(buf, 0, n)
                    if (headersAndBody.toString(StandardCharsets.ISO_8859_1.name()).contains("hello=1")) break
                }
                captured.write(headersAndBody.toByteArray())
                s.getOutputStream().write(
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                        .toByteArray(StandardCharsets.ISO_8859_1)
                )
                s.getOutputStream().flush()
            }
        }

        val req = ("POST /submit HTTP/1.1\r\n" +
            "Host: example.com\r\n" +
            "Transfer-Encoding: chunked\r\n" +
            "Connection: close\r\n\r\n" +
            "7\r\nhello=1\r\n0\r\n\r\n").toByteArray(StandardCharsets.ISO_8859_1)
        val out = ByteArrayOutputStream()
        optimizer.handleHttpSession(ByteArrayInputStream(req), out, "127.0.0.1", port, false, "com.example.test")
        serverThread.join(2_000)
        server.close()

        val upstreamRaw = String(captured.toByteArray(), StandardCharsets.ISO_8859_1)
        assertFalse(upstreamRaw.contains("Transfer-Encoding", ignoreCase = true))
        assertTrue(upstreamRaw.contains("Content-Length: 7"))
        assertTrue(upstreamRaw.endsWith("hello=1"))
    }

    @Test
    fun `stripCdnIntegrityAttributes strips boolean crossorigin and diagnostic 502 has X-PourData-Error`() {
        val (optimizer, _) = createOptimizer()
        val html = """<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js" crossorigin integrity="sha384-abc"></script>"""
        val stripped = optimizer.stripCdnIntegrityAttributes(html, setOf("cdnjs.cloudflare.com"))
        assertFalse(stripped.contains("crossorigin"))
        assertFalse(stripped.contains("integrity"))

        val (failOpt, _) = createOptimizer()
        val out = ByteArrayOutputStream()
        val req = "GET / HTTP/1.1\r\nHost: unreachable.invalid\r\nConnection: close\r\n\r\n"
            .toByteArray(StandardCharsets.ISO_8859_1)
        failOpt.handleHttpSession(ByteArrayInputStream(req), out, "127.0.0.2", 1, false, "com.example.test")
        val resp = String(out.toByteArray(), StandardCharsets.UTF_8)
        assertTrue(resp.startsWith("HTTP/1.1 502 Bad Gateway"))
        assertTrue(resp.contains("X-PourData-Error:"))
        assertTrue(resp.contains("PourData 502 Bad Gateway"))
    }

    @Test
    fun `http tracker blocking stops upstream connect and updates tracker stats`() {
        val (optimizer, stats) = createOptimizer(
            settings = AppSettings(dnsAdBlockerEnabled = true),
            isHostBlocked = { host -> host == "doubleclick.net" }
        )
        val out = ByteArrayOutputStream()
        val req = "GET /pagead/ads.js HTTP/1.1\r\nHost: doubleclick.net\r\nConnection: close\r\n\r\n"
            .toByteArray(StandardCharsets.ISO_8859_1)
        optimizer.handleHttpSession(ByteArrayInputStream(req), out, "127.0.0.2", 1, true, "org.chromium.chrome")
        val resp = String(out.toByteArray(), StandardCharsets.UTF_8)
        assertTrue(resp.startsWith("HTTP/1.1 200 OK"))
        assertTrue(resp.contains("X-PourData-Action: tracker-blocked"))
        assertTrue(stats.events.any { it.startsWith("BLOCKED:doubleclick.net") })
        assertEquals(1L, stats.trackersBlocked)
        assertEquals(1L, stats.totalRequests)
        assertTrue(stats.totalBytesSaved > 0L)
    }

    @Test
    fun `upstream connect sets tcpNoDelay before protectSocket and skips resolveAlternateIps on primary hit`() {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val serverThread = thread(start = true) {
            server.accept().use { s ->
                val inp = s.getInputStream()
                val buf = ByteArray(1024)
                inp.read(buf)
                s.getOutputStream().write(
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                        .toByteArray(StandardCharsets.ISO_8859_1)
                )
                s.getOutputStream().flush()
            }
        }
        var altCalled = false
        var noDelayWhenProtected = false
        val (optimizer, _) = createOptimizer(
            protectSocket = { sock ->
                noDelayWhenProtected = sock.tcpNoDelay
                true
            },
            resolveAlternateIps = {
                altCalled = true
                emptyList()
            }
        )
        val out = ByteArrayOutputStream()
        val req = "GET /ping HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
            .toByteArray(StandardCharsets.ISO_8859_1)
        optimizer.handleHttpSession(ByteArrayInputStream(req), out, "127.0.0.1", port, false, "org.chromium.chrome")
        serverThread.join(2_000)
        server.close()

        assertTrue(noDelayWhenProtected)
        assertFalse(altCalled)
        assertTrue(String(out.toByteArray(), StandardCharsets.ISO_8859_1).endsWith("OK"))
    }

    @Test
    fun `idle client SocketTimeoutException before first request does not log PROXY_ERROR`() {
        val (optimizer, stats) = createOptimizer()
        val timeoutStream = object : java.io.InputStream() {
            override fun read(): Int = throw SocketTimeoutException("Read timed out")
        }
        optimizer.handleHttpSession(timeoutStream, ByteArrayOutputStream(), "127.0.0.1", 80, false, "org.chromium.chrome")
        assertTrue(stats.events.isEmpty())
    }

    @Test
    fun `upstream connect lazily falls back to resolveAlternateIps when primary IP refuses connection`() {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val serverThread = thread(start = true) {
            server.accept().use { s ->
                val inp = s.getInputStream()
                val buf = ByteArray(1024)
                inp.read(buf)
                s.getOutputStream().write(
                    "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nFALLBACK"
                        .toByteArray(StandardCharsets.ISO_8859_1)
                )
                s.getOutputStream().flush()
            }
        }
        var altCalled = false
        val (optimizer, _) = createOptimizer(
            resolveAlternateIps = {
                altCalled = true
                listOf(InetAddress.getByName("127.0.0.1"))
            }
        )
        val out = ByteArrayOutputStream()
        val req = "GET /fallback HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
            .toByteArray(StandardCharsets.ISO_8859_1)
        optimizer.handleHttpSession(ByteArrayInputStream(req), out, "127.0.0.2", port, false, "org.chromium.chrome")
        serverThread.join(2_000)
        server.close()

        assertTrue(altCalled)
        assertTrue(String(out.toByteArray(), StandardCharsets.ISO_8859_1).endsWith("FALLBACK"))
    }
}
