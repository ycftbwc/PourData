package com.pourdata.app.proxy

import com.pourdata.app.cloudflare.CertPinningBypassManager
import com.pourdata.app.cloudflare.CloudflareBypassDetector
import com.pourdata.app.data.SettingsRepository
import com.pourdata.app.data.StatsRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.PushbackInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket

class LocalTlsProxyServer(
    private val caCertificateManager: CaCertificateManager,
    private val cloudflareDetector: CloudflareBypassDetector,
    private val certPinningManager: CertPinningBypassManager,
    private val httpTrafficOptimizer: HttpTrafficOptimizer,
    private val settingsRepository: SettingsRepository,
    private val statsRepository: StatsRepository,
    private val protectSocket: (Socket) -> Boolean = { true }
) {

    data class ConnectionMeta(
        val targetHost: String,
        val targetPort: Int,
        val appPackage: String
    )

    companion object {
        private const val BACKLOG = 64
        private const val PEEK_BUFFER_SIZE = 4096
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val SOCKET_TIMEOUT_MS = 30_000
        private const val TUNNEL_BUFFER_SIZE = 16_384
    }

    private val connectionMetaMap = ConcurrentHashMap<Int, ConnectionMeta>()
    private var serverSocket: ServerSocket? = null
    private var scope: CoroutineScope? = null
    private var acceptJob: Job? = null

    @Volatile
    var port: Int = 0
        private set

    fun start(): Int {
        if (serverSocket != null && serverSocket?.isClosed == false) {
            return port
        }
        val socket = ServerSocket(0, BACKLOG, InetAddress.getByName("127.0.0.1"))
        serverSocket = socket
        port = socket.localPort

        val serverScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        scope = serverScope
        acceptJob = serverScope.launch {
            while (isActive && !socket.isClosed) {
                try {
                    val clientSocket = socket.accept()
                    launch {
                        handleClient(clientSocket)
                    }
                } catch (_: IOException) {
                    if (socket.isClosed) break
                }
            }
        }
        return port
    }

    fun stop() {
        acceptJob?.cancel()
        acceptJob = null
        scope?.cancel()
        scope = null
        runCatching { serverSocket?.close() }
        serverSocket = null
        port = 0
        connectionMetaMap.clear()
    }

    fun registerConnectionMeta(clientPort: Int, meta: ConnectionMeta) {
        connectionMetaMap[clientPort] = meta
    }

    private fun handleClient(clientSocket: Socket) {
        try {
            clientSocket.soTimeout = SOCKET_TIMEOUT_MS
            val meta = connectionMetaMap.remove(clientSocket.port)
            val pushbackIn = PushbackInputStream(clientSocket.getInputStream(), PEEK_BUFFER_SIZE)

            val peekBuffer = ByteArray(PEEK_BUFFER_SIZE)
            val peekedLen = pushbackIn.read(peekBuffer)
            if (peekedLen <= 0) {
                runCatching { clientSocket.close() }
                return
            }
            pushbackIn.unread(peekBuffer, 0, peekedLen)

            val clientHello = TlsClientHelloInspector.inspectClientHello(peekBuffer, peekedLen)
            val isPlaintextHttp = !clientHello.isTls &&
                TlsClientHelloInspector.isLikelyHttpPlaintext(peekBuffer, peekedLen)

            val sniHost = clientHello.sniHostname
            val httpHost = if (isPlaintextHttp) extractHttpHost(peekBuffer, peekedLen) else null

            val targetHost = meta?.targetHost?.takeIf { it.isNotBlank() }
                ?: sniHost
                ?: httpHost
                ?: ""
            val targetPort = meta?.targetPort ?: if (clientHello.isTls) 443 else 80
            val appPackage = meta?.appPackage ?: "unknown"

            if (targetHost.isEmpty()) {
                runCatching { clientSocket.close() }
                return
            }

            val settings = settingsRepository.settings.value
            val isNonHttpPort = TlsClientHelloInspector.isNonHttpPort(targetPort)
            val isNonHttpAlpn = clientHello.alpnProtocols.isNotEmpty() &&
                clientHello.alpnProtocols.none { it == "http/1.1" || it == "h2" }
            val isCloudflareBypass = settings.autoBypassCloudflare &&
                sniHost != null &&
                cloudflareDetector.isCachedBypassHost(sniHost)
            val isPinningBypass = settings.autoBypassCertPinning &&
                certPinningManager.shouldBypassTls(appPackage, sniHost ?: targetHost)

            val shouldBypass = isNonHttpPort ||
                isNonHttpAlpn ||
                !settings.deepOptimizationEnabled ||
                isCloudflareBypass ||
                isPinningBypass

            if (shouldBypass || (!clientHello.isTls && !isPlaintextHttp)) {
                val action = if (isCloudflareBypass || isPinningBypass) "BYPASSED" else "PASSTHROUGH"
                val reason = when {
                    isCloudflareBypass -> "Cached Cloudflare bypass"
                    isPinningBypass -> "Cert pinning bypass"
                    isNonHttpPort -> "Non-HTTP port $targetPort"
                    isNonHttpAlpn -> "Non-HTTP ALPN ${clientHello.alpnProtocols}"
                    !settings.deepOptimizationEnabled -> "Deep optimization disabled"
                    else -> "Non-HTTP raw stream"
                }
                statsRepository.recordEvent(
                    appPackage = appPackage,
                    host = targetHost,
                    action = action,
                    reason = reason
                )
                tunnelRawTcp(clientSocket, pushbackIn, targetHost, targetPort)
                return
            }

            if (clientHello.isTls) {
                val effectiveSni = sniHost ?: targetHost
                val sslContext = caCertificateManager.createServerSslContext(effectiveSni)
                val serverSslSocket = sslContext.socketFactory.createSocket(
                    clientSocket,
                    pushbackIn,
                    true
                ) as SSLSocket
                serverSslSocket.useClientMode = false
                serverSslSocket.soTimeout = SOCKET_TIMEOUT_MS

                try {
                    serverSslSocket.startHandshake()
                } catch (e: SSLHandshakeException) {
                    val reason = e.message ?: "SSLHandshakeException"
                    certPinningManager.recordPinningFailure(appPackage, effectiveSni, reason)
                    statsRepository.recordEvent(
                        appPackage = appPackage,
                        host = effectiveSni,
                        action = "BYPASSED",
                        reason = "TLS pinning/handshake failure: $reason"
                    )
                    runCatching { serverSslSocket.close() }
                    return
                } catch (e: IOException) {
                    val reason = e.message ?: "Immediate EOF/RST after ServerHello"
                    certPinningManager.recordPinningFailure(appPackage, effectiveSni, reason)
                    statsRepository.recordEvent(
                        appPackage = appPackage,
                        host = effectiveSni,
                        action = "BYPASSED",
                        reason = "TLS handshake IO error: $reason"
                    )
                    runCatching { serverSslSocket.close() }
                    return
                }

                try {
                    httpTrafficOptimizer.handleHttpStream(
                        clientIn = serverSslSocket.inputStream,
                        clientOut = serverSslSocket.outputStream,
                        targetHost = targetHost,
                        targetPort = targetPort,
                        isHttps = true,
                        appPackage = appPackage
                    )
                } finally {
                    runCatching { serverSslSocket.close() }
                }
            } else {
                // Plaintext HTTP
                try {
                    httpTrafficOptimizer.handleHttpStream(
                        clientIn = pushbackIn,
                        clientOut = clientSocket.getOutputStream(),
                        targetHost = targetHost,
                        targetPort = targetPort,
                        isHttps = false,
                        appPackage = appPackage
                    )
                } finally {
                    runCatching { clientSocket.close() }
                }
            }
        } catch (_: Exception) {
            runCatching { clientSocket.close() }
        }
    }

    private fun tunnelRawTcp(
        clientSocket: Socket,
        clientIn: InputStream,
        targetHost: String,
        targetPort: Int
    ) {
        val upstreamSocket = Socket()
        try {
            protectSocket(upstreamSocket)
            upstreamSocket.soTimeout = SOCKET_TIMEOUT_MS
            upstreamSocket.connect(InetSocketAddress(targetHost, targetPort), CONNECT_TIMEOUT_MS)

            val clientOut = clientSocket.getOutputStream()
            val upstreamIn = upstreamSocket.getInputStream()
            val upstreamOut = upstreamSocket.getOutputStream()

            val t1 = Thread {
                copyStream(clientIn, upstreamOut)
                runCatching { upstreamSocket.shutdownOutput() }
            }
            val t2 = Thread {
                copyStream(upstreamIn, clientOut)
                runCatching { clientSocket.shutdownOutput() }
            }
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        } finally {
            runCatching { upstreamSocket.close() }
            runCatching { clientSocket.close() }
        }
    }

    private fun copyStream(input: InputStream, output: OutputStream) {
        val buffer = ByteArray(TUNNEL_BUFFER_SIZE)
        try {
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                output.write(buffer, 0, read)
                output.flush()
            }
        } catch (_: IOException) {
            // Stream closed
        }
    }

    private fun extractHttpHost(data: ByteArray, length: Int): String? {
        val text = String(data, 0, minOf(length, data.size), StandardCharsets.ISO_8859_1)
        val lines = text.split("\r\n")
        for (line in lines) {
            if (line.startsWith("Host:", ignoreCase = true)) {
                return line.substringAfter(':').trim().substringBefore(':').takeIf { it.isNotEmpty() }
            }
        }
        return null
    }
}
