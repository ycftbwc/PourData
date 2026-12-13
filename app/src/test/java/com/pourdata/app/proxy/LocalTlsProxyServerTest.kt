package com.pourdata.app.proxy

import com.pourdata.app.cloudflare.CertPinningBypassManager
import com.pourdata.app.cloudflare.CloudflareBypassDetector
import com.pourdata.app.data.AppSettings
import com.pourdata.app.localcdn.AssetProvider
import com.pourdata.app.localcdn.LocalCdnEngine
import com.pourdata.app.rules.WebFontFilter
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Security
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import kotlin.concurrent.thread

class LocalTlsProxyServerTest {

    private class RecordingStatsSink : TrafficStatsSink {
        val events = CopyOnWriteArrayList<Pair<String, String>>()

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
            events.add(action to "$host:$reason")
        }

        override fun recordBypassHost(type: String, host: String, appPackage: String, reason: String) {
            events.add("BYPASS_$type" to host)
        }
    }

    private val tempDirs = mutableListOf<File>()

    @After
    fun tearDown() {
        tempDirs.forEach { it.deleteRecursively() }
        tempDirs.clear()
    }

    private fun readAllWithTrace(inp: InputStream, sink: RecordingStatsSink, label: String): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        try {
            while (true) {
                val n = inp.read(buf)
                if (n == -1) break
                out.write(buf, 0, n)
            }
        } catch (e: Exception) {
            val partial = String(out.toByteArray(), StandardCharsets.ISO_8859_1)
            fail("$label failed (${e.javaClass.simpleName}: ${e.message}); partialBytes=${out.size()} partial='${partial.take(300)}' events=${sink.events}")
        }
        return String(out.toByteArray(), StandardCharsets.UTF_8)
    }

    private fun createTestSslContexts(host: String): Pair<SSLContext, SSLContext> {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
        }
        val kpg = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
        val caKeys = kpg.generateKeyPair()
        val leafKeys = kpg.generateKeyPair()
        val now = System.currentTimeMillis()
        val notBefore = Date(now - 60_000L)
        val notAfter = Date(now + 86_400_000L)

        val caSubject = X500Name("CN=PourData Test CA, O=PourData, C=US")
        val caBuilder = JcaX509v3CertificateBuilder(
            caSubject,
            BigInteger.ONE,
            notBefore,
            notAfter,
            caSubject,
            caKeys.public
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            addExtension(
                Extension.keyUsage,
                true,
                KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign or KeyUsage.digitalSignature)
            )
        }
        val caSigner = JcaContentSignerBuilder("SHA256WithRSAEncryption")
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .build(caKeys.private)
        val caCert: X509Certificate = JcaX509CertificateConverter()
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .getCertificate(caBuilder.build(caSigner))

        val leafSubject = X500Name("CN=$host")
        val leafBuilder = JcaX509v3CertificateBuilder(
            caSubject,
            BigInteger.valueOf(2L),
            notBefore,
            notAfter,
            leafSubject,
            leafKeys.public
        ).apply {
            addExtension(Extension.basicConstraints, false, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyEncipherment))
            addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth))
            addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.dNSName, host)))
        }
        val leafSigner = JcaContentSignerBuilder("SHA256WithRSAEncryption")
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .build(caKeys.private)
        val leafCert: X509Certificate = JcaX509CertificateConverter()
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .getCertificate(leafBuilder.build(leafSigner))

        val serverKs = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry("leaf", leafKeys.private, "pass".toCharArray(), arrayOf(leafCert, caCert))
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(serverKs, "pass".toCharArray())
        }
        val serverCtx = SSLContext.getInstance("TLS").apply {
            init(kmf.keyManagers, null, null)
        }

        val trustKs = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("ca", caCert)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(trustKs)
        }
        val clientCtx = SSLContext.getInstance("TLS").apply {
            init(null, tmf.trustManagers, null)
        }
        return serverCtx to clientCtx
    }

    @Test
    fun `tls mitm serves request end to end without zero-byte close`() {
        val cdnHost = "cdnjs.cloudflare.com"
        val (serverCtx, clientCtx) = createTestSslContexts(cdnHost)
        val cacheDir = Files.createTempDirectory("pourdata_proxy_tls_test").toFile()
        tempDirs.add(cacheDir)
        val statsSink = RecordingStatsSink()
        val jsPayload = "/* jquery ok */".toByteArray(StandardCharsets.UTF_8)

        val optimizer = HttpTrafficOptimizer(
            cloudflareBypassDetector = CloudflareBypassDetector(),
            certPinningBypassManager = CertPinningBypassManager(),
            localCdnEngine = LocalCdnEngine(AssetProvider { path ->
                if (path == "localcdn/jquery-3.7.1.min.js") jsPayload else null
            }),
            webFontFilter = WebFontFilter(),
            responseCache = LocalResponseCache(cacheDir),
            settingsProvider = { AppSettings(deepOptimizationEnabled = true) },
            statsSink = statsSink,
            protectSocket = { true }
        )

        val proxy = LocalTlsProxyServer(
            createServerSslContext = { serverCtx },
            cloudflareBypassDetector = CloudflareBypassDetector(),
            certPinningBypassManager = CertPinningBypassManager(),
            httpTrafficOptimizer = optimizer,
            settingsProvider = { AppSettings(deepOptimizationEnabled = true) },
            statsSink = statsSink,
            protectSocket = { true }
        )
        val proxyPort = proxy.start()
        try {
            val rawClient = Socket()
            rawClient.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
            proxy.registerConnectionMeta(rawClient.localPort, "127.0.0.1", 443, "com.android.chrome")
            rawClient.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), proxyPort), 3_000)

            val sslSocket = clientCtx.socketFactory.createSocket(rawClient, cdnHost, 443, true) as SSLSocket
            sslSocket.sslParameters = sslSocket.sslParameters.apply {
                serverNames = listOf(SNIHostName(cdnHost))
            }
            sslSocket.soTimeout = 5_000
            sslSocket.use { tls ->
                try {
                    tls.startHandshake()
                } catch (e: Exception) {
                    fail("TLS handshake failed (${e.javaClass.simpleName}: ${e.message}); events=${statsSink.events}")
                }
                val out = tls.getOutputStream()
                out.write(
                    ("GET /ajax/libs/jquery/3.7.1/jquery.min.js HTTP/1.1\r\n" +
                        "Host: $cdnHost\r\n" +
                        "Connection: close\r\n\r\n").toByteArray(StandardCharsets.ISO_8859_1)
                )
                out.flush()

                val responseText = readAllWithTrace(tls.getInputStream(), statsSink, "tls_mitm")
                assertTrue("Expected 200 OK, got: $responseText events=${statsSink.events}", responseText.startsWith("HTTP/1.1 200 OK"))
                assertTrue(responseText.contains("X-PourData-Source: local-cdn"))
                assertTrue(responseText.endsWith("/* jquery ok */"))
            }
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun `plaintext http proxies end to end with Save-Data header through LocalTlsProxyServer`() {
        val cacheDir = Files.createTempDirectory("pourdata_proxy_http_test").toFile()
        tempDirs.add(cacheDir)
        val statsSink = RecordingStatsSink()
        val capturedRequest = AtomicReference("")
        val serverErr = AtomicReference<String?>(null)

        val upstream = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val upstreamPort = upstream.localPort
        val serverThread = thread(start = true) {
            try {
                upstream.accept().use { s ->
                    val inp = s.getInputStream()
                    val buf = ByteArrayOutputStream()
                    while (true) {
                        val b = inp.read()
                        if (b == -1) break
                        buf.write(b)
                        if (buf.toString(StandardCharsets.ISO_8859_1.name()).endsWith("\r\n\r\n")) break
                    }
                    capturedRequest.set(buf.toString(StandardCharsets.ISO_8859_1.name()))
                    s.getOutputStream().write(
                        ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nWORLD")
                            .toByteArray(StandardCharsets.ISO_8859_1)
                    )
                    s.getOutputStream().flush()
                }
            } catch (e: Exception) {
                serverErr.set("${e.javaClass.simpleName}: ${e.message}")
            }
        }

        val optimizer = HttpTrafficOptimizer(
            cloudflareBypassDetector = CloudflareBypassDetector(),
            certPinningBypassManager = CertPinningBypassManager(),
            localCdnEngine = LocalCdnEngine(AssetProvider { null }),
            webFontFilter = WebFontFilter(),
            responseCache = LocalResponseCache(cacheDir),
            settingsProvider = { AppSettings(deepOptimizationEnabled = true) },
            statsSink = statsSink,
            protectSocket = { true }
        )
        val (serverCtx, _) = createTestSslContexts("example.com")
        val proxy = LocalTlsProxyServer(
            createServerSslContext = { serverCtx },
            cloudflareBypassDetector = CloudflareBypassDetector(),
            certPinningBypassManager = CertPinningBypassManager(),
            httpTrafficOptimizer = optimizer,
            settingsProvider = { AppSettings(deepOptimizationEnabled = true) },
            statsSink = statsSink,
            protectSocket = { true }
        )
        val proxyPort = proxy.start()
        try {
            val client = Socket()
            client.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
            proxy.registerConnectionMeta(client.localPort, "127.0.0.1", upstreamPort, "com.android.chrome")
            client.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), proxyPort), 3_000)
            client.soTimeout = 5_000
            client.use { sock ->
                val out = sock.getOutputStream()
                out.write(
                    ("GET /hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                        .toByteArray(StandardCharsets.ISO_8859_1)
                )
                out.flush()
                val resp = readAllWithTrace(sock.getInputStream(), statsSink, "plaintext_http serverErr=${serverErr.get()}")
                assertTrue("Expected 200 OK, got: $resp events=${statsSink.events}", resp.startsWith("HTTP/1.1 200 OK"))
                assertTrue(resp.endsWith("WORLD"))
            }
            serverThread.join(2_000)
            assertTrue("Expected Save-Data in '${capturedRequest.get()}'", capturedRequest.get().contains("Save-Data: on"))
        } finally {
            upstream.close()
            proxy.stop()
        }
    }

    @Test
    fun `rawPassthrough falls back to alternate IP and returns 502 on plaintext failure`() {
        val cacheDir = Files.createTempDirectory("pourdata_proxy_passthrough_test").toFile()
        tempDirs.add(cacheDir)
        val statsSink = RecordingStatsSink()
        val (serverCtx, _) = createTestSslContexts("bypass.example.com")
        val serverErr = AtomicReference<String?>(null)

        val upstream = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val upstreamPort = upstream.localPort
        val serverThread = thread(start = true) {
            try {
                upstream.accept().use { s ->
                    val inp = s.getInputStream()
                    val buf = ByteArrayOutputStream()
                    while (true) {
                        val b = inp.read()
                        if (b == -1) break
                        buf.write(b)
                        if (buf.toString(StandardCharsets.ISO_8859_1.name()).endsWith("\r\n\r\n")) break
                    }
                    s.getOutputStream().write(
                        ("HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nPASSTHROUGH_OK")
                            .toByteArray(StandardCharsets.ISO_8859_1)
                    )
                    s.getOutputStream().flush()
                }
            } catch (e: Exception) {
                serverErr.set("${e.javaClass.simpleName}: ${e.message}")
            }
        }

        val optimizer = HttpTrafficOptimizer(
            cloudflareBypassDetector = CloudflareBypassDetector(),
            certPinningBypassManager = CertPinningBypassManager(),
            localCdnEngine = LocalCdnEngine(AssetProvider { null }),
            webFontFilter = WebFontFilter(),
            responseCache = LocalResponseCache(cacheDir),
            settingsProvider = { AppSettings(deepOptimizationEnabled = false) },
            statsSink = statsSink,
            protectSocket = { true }
        )
        val proxy = LocalTlsProxyServer(
            createServerSslContext = { serverCtx },
            cloudflareBypassDetector = CloudflareBypassDetector(),
            certPinningBypassManager = CertPinningBypassManager(),
            httpTrafficOptimizer = optimizer,
            settingsProvider = { AppSettings(deepOptimizationEnabled = false) },
            statsSink = statsSink,
            protectSocket = { true },
            resolveAlternateIps = { listOf(InetAddress.getByName("127.0.0.1")) }
        )
        val proxyPort = proxy.start()
        try {
            val clientOk = Socket()
            clientOk.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
            proxy.registerConnectionMeta(clientOk.localPort, "127.0.0.2", upstreamPort, "com.android.chrome")
            clientOk.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), proxyPort), 3_000)
            clientOk.soTimeout = 5_000
            clientOk.use { sock ->
                sock.getOutputStream().write(
                    ("GET /raw HTTP/1.1\r\nHost: bypass.example.com\r\nConnection: close\r\n\r\n")
                        .toByteArray(StandardCharsets.ISO_8859_1)
                )
                sock.getOutputStream().flush()
                val resp = readAllWithTrace(sock.getInputStream(), statsSink, "passthrough_ok serverErr=${serverErr.get()}")
                assertTrue("Expected 200 OK via fallback IP, got: $resp events=${statsSink.events}", resp.startsWith("HTTP/1.1 200 OK"))
                assertTrue(resp.endsWith("PASSTHROUGH_OK"))
            }
            serverThread.join(2_000)
            upstream.close()

            val proxyFail = LocalTlsProxyServer(
                createServerSslContext = { serverCtx },
                cloudflareBypassDetector = CloudflareBypassDetector(),
                certPinningBypassManager = CertPinningBypassManager(),
                httpTrafficOptimizer = optimizer,
                settingsProvider = { AppSettings(deepOptimizationEnabled = false) },
                statsSink = statsSink,
                protectSocket = { false }
            )
            val failPort = proxyFail.start()
            try {
                val clientFail = Socket()
                clientFail.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
                proxyFail.registerConnectionMeta(clientFail.localPort, "127.0.0.1", upstreamPort, "com.android.chrome")
                clientFail.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), failPort), 3_000)
                clientFail.soTimeout = 5_000
                clientFail.use { sock ->
                    sock.getOutputStream().write(
                        ("GET /fail HTTP/1.1\r\nHost: fail.example.com\r\nConnection: close\r\n\r\n")
                            .toByteArray(StandardCharsets.ISO_8859_1)
                    )
                    sock.getOutputStream().flush()
                    val resp = readAllWithTrace(sock.getInputStream(), statsSink, "passthrough_fail")
                    assertTrue("Expected 502 Bad Gateway, got: $resp events=${statsSink.events}", resp.startsWith("HTTP/1.1 502 Bad Gateway"))
                }
                assertTrue(statsSink.events.any { it.first == "PASSTHROUGH_ERROR" })
            } finally {
                proxyFail.stop()
            }
        } finally {
            runCatching { upstream.close() }
            proxy.stop()
        }
    }
    @Test
    fun `tls rawPassthrough forwards ClientHello immediately without PushbackInputStream deadlock`() {
        val tlsHost = "bypass-tls.example.com"
        val (serverCtx, clientCtx) = createTestSslContexts(tlsHost)
        val cacheDir = Files.createTempDirectory("pourdata_proxy_tls_passthrough").toFile()
        tempDirs.add(cacheDir)
        val statsSink = RecordingStatsSink()

        val upstreamSs = serverCtx.serverSocketFactory.createServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val upstreamPort = upstreamSs.localPort
        val serverThread = thread(start = true) {
            (upstreamSs.accept() as SSLSocket).use { s ->
                s.soTimeout = 5_000
                s.startHandshake()
                val inp = s.getInputStream()
                val buf = ByteArrayOutputStream()
                while (true) {
                    val b = inp.read()
                    if (b == -1) break
                    buf.write(b)
                    if (buf.toString(StandardCharsets.ISO_8859_1.name()).endsWith("\r\n\r\n")) break
                }
                s.getOutputStream().write(
                    ("HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nBYPASS_TLS")
                        .toByteArray(StandardCharsets.ISO_8859_1)
                )
                s.getOutputStream().flush()
            }
        }

        val optimizer = HttpTrafficOptimizer(
            cloudflareBypassDetector = CloudflareBypassDetector(),
            certPinningBypassManager = CertPinningBypassManager(),
            localCdnEngine = LocalCdnEngine(AssetProvider { null }),
            webFontFilter = WebFontFilter(),
            responseCache = LocalResponseCache(cacheDir),
            settingsProvider = { AppSettings(deepOptimizationEnabled = false) },
            statsSink = statsSink,
            protectSocket = { true }
        )
        val proxy = LocalTlsProxyServer(
            createServerSslContext = { serverCtx },
            cloudflareBypassDetector = CloudflareBypassDetector(),
            certPinningBypassManager = CertPinningBypassManager(),
            httpTrafficOptimizer = optimizer,
            settingsProvider = { AppSettings(deepOptimizationEnabled = false) },
            statsSink = statsSink,
            protectSocket = { true }
        )
        val proxyPort = proxy.start()
        try {
            val rawClient = Socket()
            rawClient.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
            proxy.registerConnectionMeta(rawClient.localPort, "127.0.0.1", upstreamPort, "com.android.chrome")
            rawClient.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), proxyPort), 3_000)

            val tlsClient = clientCtx.socketFactory.createSocket(rawClient, tlsHost, upstreamPort, true) as SSLSocket
            tlsClient.sslParameters = tlsClient.sslParameters.apply {
                serverNames = listOf(SNIHostName(tlsHost))
            }
            tlsClient.soTimeout = 5_000
            tlsClient.use { tls ->
                tls.startHandshake()
                tls.getOutputStream().write(
                    ("GET /ping HTTP/1.1\r\nHost: $tlsHost\r\nConnection: close\r\n\r\n")
                        .toByteArray(StandardCharsets.ISO_8859_1)
                )
                tls.getOutputStream().flush()
                val resp = readAllWithTrace(tls.getInputStream(), statsSink, "tls_passthrough")
                assertTrue("Expected BYPASS_TLS, got: $resp", resp.startsWith("HTTP/1.1 200 OK") && resp.endsWith("BYPASS_TLS"))
            }
            serverThread.join(2_000)
        } finally {
            runCatching { upstreamSs.close() }
            proxy.stop()
        }
    }
}
