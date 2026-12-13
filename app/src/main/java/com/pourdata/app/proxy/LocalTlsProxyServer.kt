package com.pourdata.app.proxy

import android.os.Build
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
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.io.PushbackInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket

class LocalTlsProxyServer(
    private val caCertificateManager: CaCertificateManager,
    private val cloudflareBypassDetector: CloudflareBypassDetector,
    private val certPinningBypassManager: CertPinningBypassManager,
    private val httpTrafficOptimizer: HttpTrafficOptimizer,
    private val settingsRepository: SettingsRepository,
    private val statsRepository: StatsRepository,
    private val protectSocket: (Socket) -> Boolean
) {
    data class ConnectionMeta(
        val targetHost: String,
        val targetPort: Int,
        val appPackage: String
    )

    private val connectionMetaMap = ConcurrentHashMap<Int, ConnectionMeta>()
    private var serverSocket: ServerSocket? = null
    private var scope: CoroutineScope? = null
    private var acceptJob: Job? = null

    val localPort: Int
        get() = serverSocket?.localPort ?: -1

    fun start(): Int {
        if (serverSocket != null && serverSocket?.isClosed == false) {
            return localPort
        }
        val ss = ServerSocket(0, 128, InetAddress.getByName("127.0.0.1"))
        serverSocket = ss
        val coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        scope = coroutineScope

        acceptJob = coroutineScope.launch {
            while (isActive && !ss.isClosed) {
                try {
                    val client = ss.accept()
                    launch { handleClient(client) }
                } catch (_: Exception) {
                    if (ss.isClosed) break
                }
            }
        }
        return ss.localPort
    }

    fun stop() {
        acceptJob?.cancel()
        acceptJob = null
        scope?.cancel()
        scope = null
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        connectionMetaMap.clear()
    }

    fun registerConnectionMeta(
        clientPort: Int,
        targetHost: String,
        targetPort: Int,
        appPackage: String
    ) {
        connectionMetaMap[clientPort] = ConnectionMeta(
            targetHost = targetHost,
            targetPort = targetPort,
            appPackage = appPackage
        )
    }

    private fun handleClient(clientSocket: Socket) {
        clientSocket.use { client ->
            val meta = connectionMetaMap.remove(client.port)
            val targetHost = meta?.targetHost ?: return
            val targetPort = meta?.targetPort ?: 443
            val appPackage = meta?.appPackage ?: "unknown"

            val pushbackIn = PushbackInputStream(client.getInputStream(), PEEK_BUFFER_SIZE)
            val peekBuf = ByteArray(PEEK_BUFFER_SIZE)
            val peekLen = try {
                pushbackIn.read(peekBuf)
            } catch (_: Exception) {
                -1
            }
            if (peekLen <= 0) return
            pushbackIn.unread(peekBuf, 0, peekLen)

            val helloInfo = TlsClientHelloInspector.inspectClientHello(peekBuf, peekLen)
            val sni = helloInfo.sniHostname ?: targetHost
            val settings = settingsRepository.settings.value

            val isNonHttpAlpn = helloInfo.alpnProtocols.isNotEmpty() &&
                helloInfo.alpnProtocols.none { it.startsWith("http/", ignoreCase = true) || it == "h2" }

            val shouldBypass = !settings.deepOptimizationEnabled ||
                TlsClientHelloInspector.isNonHttpPort(targetPort) ||
                isNonHttpAlpn ||
                (settings.autoBypassCloudflare && cloudflareBypassDetector.isCachedBypassHost(sni)) ||
                (settings.autoBypassCertPinning && certPinningBypassManager.shouldBypassTls(appPackage, sni))

            if (shouldBypass) {
                val bypassReason = when {
                    !settings.deepOptimizationEnabled -> "Deep optimization off"
                    TlsClientHelloInspector.isNonHttpPort(targetPort) -> "Non-HTTP port $targetPort"
                    isNonHttpAlpn -> "Non-HTTP ALPN"
                    settings.autoBypassCloudflare && cloudflareBypassDetector.isCachedBypassHost(sni) -> "Cloudflare bypass cache"
                    else -> "Cert pinning bypass"
                }
                statsRepository.recordEvent(
                    appPackage = appPackage,
                    host = sni,
                    action = if (settings.deepOptimizationEnabled) "BYPASSED" else "PASSTHROUGH",
                    reason = bypassReason,
                    requestsDelta = 1L
                )
                rawPassthrough(pushbackIn, client.getOutputStream(), targetHost, targetPort)
                return
            }

            if (helloInfo.isTls) {
                var requestsCompleted = 0
                try {
                    val sslContext = caCertificateManager.createServerSslContext(sni)
                    val sslSocket = sslContext.socketFactory.createSocket(
                        client,
                        sni,
                        targetPort,
                        true
                    ) as SSLSocket
                    sslSocket.useClientMode = false
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        val params = sslSocket.sslParameters
                        params.applicationProtocols = arrayOf("http/1.1")
                        sslSocket.sslParameters = params
                    }
                    sslSocket.startHandshake()

                    requestsCompleted = httpTrafficOptimizer.handleHttpSession(
                        clientIn = sslSocket.inputStream,
                        clientOut = sslSocket.outputStream,
                        targetHost = sni,
                        targetPort = targetPort,
                        isTls = true,
                        appPackage = appPackage
                    )
                } catch (e: SSLHandshakeException) {
                    if (settings.autoBypassCertPinning) {
                        val reason = e.message ?: "SSLHandshakeException"
                        certPinningBypassManager.recordPinningFailure(appPackage, sni, reason)
                        statsRepository.recordBypassHost(
                            type = "CERT_PINNING",
                            host = sni,
                            appPackage = appPackage,
                            reason = reason
                        )
                    }
                } catch (e: Exception) {
                    val isPinningError = e is SSLException || e is EOFException || e is SocketException
                    if (settings.autoBypassCertPinning && requestsCompleted == 0 && isPinningError) {
                        val reason = e.message ?: e::class.java.simpleName
                        certPinningBypassManager.recordPinningFailure(appPackage, sni, reason)
                        statsRepository.recordBypassHost(
                            type = "CERT_PINNING",
                            host = sni,
                            appPackage = appPackage,
                            reason = reason
                        )
                    }
                }
            } else if (TlsClientHelloInspector.isLikelyHttpPlaintext(peekBuf, peekLen)) {
                httpTrafficOptimizer.handleHttpSession(
                    clientIn = pushbackIn,
                    clientOut = client.getOutputStream(),
                    targetHost = targetHost,
                    targetPort = targetPort,
                    isTls = false,
                    appPackage = appPackage
                )
            } else {
                statsRepository.recordEvent(
                    appPackage = appPackage,
                    host = sni,
                    action = "PASSTHROUGH",
                    reason = "Non-HTTP TCP stream",
                    requestsDelta = 1L
                )
                rawPassthrough(pushbackIn, client.getOutputStream(), targetHost, targetPort)
            }
        }
    }

    private fun rawPassthrough(
        clientIn: InputStream,
        clientOut: OutputStream,
        targetHost: String,
        targetPort: Int
    ) {
        val upstream = Socket()
        try {
            if (!protectSocket(upstream)) return
            upstream.connect(InetSocketAddress(targetHost, targetPort), CONNECT_TIMEOUT_MS)
            upstream.use { up ->
                val upIn = up.getInputStream()
                val upOut = up.getOutputStream()

                val t1 = Thread {
                    try {
                        clientIn.copyTo(upOut)
                        upOut.flush()
                    } catch (_: Exception) {
                    }
                }
                t1.start()

                try {
                    upIn.copyTo(clientOut)
                    clientOut.flush()
                } catch (_: Exception) {
                }

                t1.join(2_000)
            }
        } catch (_: Exception) {
        }
    }

    companion object {
        private const val PEEK_BUFFER_SIZE = 4096
        private const val CONNECT_TIMEOUT_MS = 10_000
    }
}
