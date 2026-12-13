package com.pourdata.app.proxy

import android.os.Build
import com.pourdata.app.cloudflare.CertPinningBypassManager
import com.pourdata.app.cloudflare.CloudflareBypassDetector
import com.pourdata.app.data.AppSettings
import com.pourdata.app.data.SettingsRepository
import com.pourdata.app.data.StatsRepository
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.ByteArrayInputStream
import java.io.SequenceInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket

class LocalTlsProxyServer(
    private val createServerSslContext: (String) -> SSLContext,
    private val cloudflareBypassDetector: CloudflareBypassDetector,
    private val certPinningBypassManager: CertPinningBypassManager,
    private val httpTrafficOptimizer: HttpTrafficOptimizer,
    private val settingsProvider: () -> AppSettings,
    private val statsSink: TrafficStatsSink,
    private val protectSocket: (Socket) -> Boolean,
    private val isSystemCaVerified: () -> Boolean = { false },
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val resolveAlternateIps: (String) -> List<InetAddress> = { emptyList() }
) {
    constructor(
        caCertificateManager: CaCertificateManager,
        cloudflareBypassDetector: CloudflareBypassDetector,
        certPinningBypassManager: CertPinningBypassManager,
        httpTrafficOptimizer: HttpTrafficOptimizer,
        settingsRepository: SettingsRepository,
        statsRepository: StatsRepository,
        protectSocket: (Socket) -> Boolean,
        isSystemCaVerified: () -> Boolean = { false },
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
        resolveAlternateIps: (String) -> List<InetAddress> = { emptyList() }
    ) : this(
        createServerSslContext = { host -> caCertificateManager.createServerSslContext(host) },
        cloudflareBypassDetector = cloudflareBypassDetector,
        certPinningBypassManager = certPinningBypassManager,
        httpTrafficOptimizer = httpTrafficOptimizer,
        settingsProvider = { settingsRepository.settings.value },
        statsSink = statsRepository.asTrafficStatsSink(),
        protectSocket = protectSocket,
        isSystemCaVerified = isSystemCaVerified,
        ioDispatcher = ioDispatcher,
        resolveAlternateIps = resolveAlternateIps
    )
    data class ConnectionMeta(
        val targetHost: String,
        val targetPort: Int,
        val appPackage: String
    )

    private data class MitmMeta(
        val sni: String,
        val targetPort: Int,
        val targetHost: String,
        val appPackage: String
    )

    private val connectionMetaMap = ConcurrentHashMap<Int, ConnectionMeta>()
    private val mitmMetaMap = ConcurrentHashMap<Int, MitmMeta>()
    private var serverSocket: ServerSocket? = null
    private var mitmServerSocket: ServerSocket? = null
    private var scope: CoroutineScope? = null
    private var acceptJob: Job? = null
    private var mitmAcceptJob: Job? = null

    val localPort: Int
        get() = serverSocket?.localPort ?: -1

    fun start(): Int {
        if (serverSocket != null && serverSocket?.isClosed == false) {
            return localPort
        }
        val ss = ServerSocket(0, 128, InetAddress.getByName("127.0.0.1"))
        serverSocket = ss
        val mitmSs = ServerSocket(0, 128, InetAddress.getByName("127.0.0.1"))
        mitmServerSocket = mitmSs
        val coroutineScope = CoroutineScope(SupervisorJob() + ioDispatcher)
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
        mitmAcceptJob = coroutineScope.launch {
            while (isActive && !mitmSs.isClosed) {
                try {
                    val mitmSocket = mitmSs.accept()
                    launch { handleMitmSocket(mitmSocket) }
                } catch (_: Exception) {
                    if (mitmSs.isClosed) break
                }
            }
        }
        return ss.localPort
    }

    fun stop() {
        acceptJob?.cancel()
        acceptJob = null
        mitmAcceptJob?.cancel()
        mitmAcceptJob = null
        scope?.cancel()
        scope = null
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        try {
            mitmServerSocket?.close()
        } catch (_: Exception) {
        }
        mitmServerSocket = null
        connectionMetaMap.clear()
        mitmMetaMap.clear()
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
            if (meta == null) {
                statsSink.recordEvent(
                    appPackage = "unknown",
                    host = "unknown",
                    action = "PROXY_ERROR",
                    reason = "Missing connection meta port ${client.port}",
                    requestsDelta = 1L
                )
                return
            }
            val targetHost = meta.targetHost
            val targetPort = meta.targetPort
            val appPackage = meta.appPackage

            try {
                client.soTimeout = 15_000
            } catch (_: Exception) {
            }
            val clientRawIn = client.getInputStream()
            val peekBuf = ByteArray(PEEK_BUFFER_SIZE)
            var peekLen = try {
                clientRawIn.read(peekBuf)
            } catch (_: Exception) {
                -1
            }
            if (peekLen <= 0) return
            if (peekBuf[0] == 0x16.toByte()) {
                while (peekLen < 5) {
                    val n = try {
                        clientRawIn.read(peekBuf, peekLen, 5 - peekLen)
                    } catch (_: Exception) {
                        -1
                    }
                    if (n <= 0) break
                    peekLen += n
                }
                if (peekLen >= 5) {
                    val recordLen = 5 + (((peekBuf[3].toInt() and 0xFF) shl 8) or (peekBuf[4].toInt() and 0xFF))
                    val targetLen = recordLen.coerceAtMost(PEEK_BUFFER_SIZE)
                    while (peekLen < targetLen) {
                        val n = try {
                            clientRawIn.read(peekBuf, peekLen, targetLen - peekLen)
                        } catch (_: Exception) {
                            -1
                        }
                        if (n <= 0) break
                        peekLen += n
                    }
                }
            }
            try {
                client.soTimeout = 0
            } catch (_: Exception) {
            }

            val helloInfo = TlsClientHelloInspector.inspectClientHello(peekBuf, peekLen)
            val isPlainHttpPeek = !helloInfo.isTls && TlsClientHelloInspector.isLikelyHttpPlaintext(peekBuf, peekLen)
            val sni = helloInfo.sniHostname
                ?: (if (isPlainHttpPeek) extractHttpHostFromPeek(peekBuf, peekLen) else null)
                ?: targetHost
            val settings = settingsProvider()

            val isNonHttpAlpn = TlsClientHelloInspector.shouldBypassAlpn(helloInfo.alpnProtocols)
            val missingSniInTls = helloInfo.isTls && helloInfo.sniHostname.isNullOrBlank()

            val shouldBypass = !settings.deepOptimizationEnabled ||
                missingSniInTls ||
                TlsClientHelloInspector.isNonHttpPort(targetPort) ||
                isNonHttpAlpn ||
                (settings.autoBypassCloudflare && cloudflareBypassDetector.isCachedBypassHost(sni)) ||
                (settings.autoBypassCertPinning && certPinningBypassManager.shouldBypassTls(appPackage, sni))

            if (shouldBypass) {
                val bypassReason = when {
                    !settings.deepOptimizationEnabled -> "Deep optimization off"
                    missingSniInTls -> "Missing SNI / ECH"
                    TlsClientHelloInspector.isNonHttpPort(targetPort) -> "Non-HTTP port $targetPort"
                    isNonHttpAlpn -> "Non-HTTP ALPN"
                    settings.autoBypassCloudflare && cloudflareBypassDetector.isCachedBypassHost(sni) -> "Cloudflare bypass cache"
                    else -> "Cert pinning bypass"
                }
                statsSink.recordEvent(
                    appPackage = appPackage,
                    host = sni,
                    action = if (settings.deepOptimizationEnabled) "BYPASSED" else "PASSTHROUGH",
                    reason = bypassReason,
                    requestsDelta = 1L
                )
                val isPlainHttp = isPlainHttpPeek
                rawPassthrough(
                    client = client,
                    initialBytes = peekBuf,
                    initialLen = peekLen,
                    clientIn = clientRawIn,
                    clientOut = client.getOutputStream(),
                    targetHost = targetHost,
                    targetPort = targetPort,
                    appPackage = appPackage,
                    sni = sni,
                    isPlaintextHttp = isPlainHttp
                )
                return
            }

            if (helloInfo.isTls) {
                client.tcpNoDelay = true
                val mitmPort = mitmServerSocket?.localPort ?: return
                val bridge = Socket()
                try {
                    bridge.tcpNoDelay = true
                    bridge.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
                    mitmMetaMap[bridge.localPort] = MitmMeta(
                        sni = sni,
                        targetPort = targetPort,
                        targetHost = targetHost,
                        appPackage = appPackage
                    )
                    bridge.connect(
                        InetSocketAddress(InetAddress.getByName("127.0.0.1"), mitmPort),
                        CONNECT_TIMEOUT_MS
                    )

                    val bridgeOut = bridge.getOutputStream()
                    val bridgeIn = bridge.getInputStream()
                    bridgeOut.write(peekBuf, 0, peekLen)
                    bridgeOut.flush()

                    val clientOut = client.getOutputStream()

                    val t1 = Thread {
                        try {
                            clientRawIn.copyTo(bridgeOut)
                            bridgeOut.flush()
                        } catch (_: Exception) {
                        } finally {
                            try {
                                bridge.shutdownOutput()
                            } catch (_: Exception) {
                            }
                        }
                    }
                    t1.start()

                    try {
                        bridgeIn.copyTo(clientOut)
                        clientOut.flush()
                    } catch (_: Exception) {
                    } finally {
                        try {
                            client.shutdownOutput()
                        } catch (_: Exception) {
                        }
                        try {
                            bridge.close()
                        } catch (_: Exception) {
                        }
                    }

                    t1.join(250)
                } catch (_: Exception) {
                } finally {
                    try {
                        bridge.close()
                    } catch (_: Exception) {
                    }
                }
            } else if (isPlainHttpPeek) {
                try {
                    client.soTimeout = CLIENT_IDLE_TIMEOUT_MS
                } catch (_: Exception) {
                }
                try {
                    val replayIn = SequenceInputStream(ByteArrayInputStream(peekBuf, 0, peekLen), clientRawIn)
                    httpTrafficOptimizer.handleHttpSession(
                        clientIn = replayIn,
                        clientOut = client.getOutputStream(),
                        targetHost = targetHost,
                        targetPort = targetPort,
                        isTls = false,
                        appPackage = appPackage
                    )
                } catch (e: Exception) {
                    statsSink.recordEvent(
                        appPackage = appPackage,
                        host = targetHost,
                        action = "PROXY_ERROR",
                        reason = "${e.javaClass.simpleName}: ${e.message?.take(120) ?: "plaintext session error"}",
                        requestsDelta = 1L
                    )
                }
            } else {
                statsSink.recordEvent(
                    appPackage = appPackage,
                    host = sni,
                    action = "PASSTHROUGH",
                    reason = "Non-HTTP TCP stream",
                    requestsDelta = 1L
                )
                rawPassthrough(
                    client = client,
                    initialBytes = peekBuf,
                    initialLen = peekLen,
                    clientIn = clientRawIn,
                    clientOut = client.getOutputStream(),
                    targetHost = targetHost,
                    targetPort = targetPort,
                    appPackage = appPackage,
                    sni = sni,
                    isPlaintextHttp = false
                )
            }
        }
    }

    private fun handleMitmSocket(mitmSocket: Socket) {
        mitmSocket.use { sock ->
            val meta = mitmMetaMap.remove(sock.port)
            if (meta == null) {
                statsSink.recordEvent(
                    appPackage = "unknown",
                    host = "unknown",
                    action = "PROXY_ERROR",
                    reason = "Missing MITM meta port ${sock.port}",
                    requestsDelta = 1L
                )
                return
            }
            val sni = meta.sni
            val targetPort = meta.targetPort
            val targetHost = meta.targetHost
            val appPackage = meta.appPackage
            val settings = settingsProvider()
            var requestsCompleted = 0
            try {
                val sslContext = createServerSslContext(sni)
                val sslSocket = sslContext.socketFactory.createSocket(
                    sock,
                    sni,
                    targetPort,
                    true
                ) as SSLSocket
                try {
                    sslSocket.useClientMode = false
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        val params = sslSocket.sslParameters
                        params.applicationProtocols = arrayOf("http/1.1")
                        sslSocket.sslParameters = params
                    }
                    sslSocket.startHandshake()
                    try {
                        sock.soTimeout = CLIENT_IDLE_TIMEOUT_MS
                    } catch (_: Exception) {
                    }

                    requestsCompleted = httpTrafficOptimizer.handleHttpSession(
                        clientIn = sslSocket.inputStream,
                        clientOut = sslSocket.outputStream,
                        targetHost = sni,
                        targetPort = targetPort,
                        isTls = true,
                        appPackage = appPackage,
                        upstreamIp = targetHost,
                        onUpgradeToRaw = {
                            try {
                                sock.soTimeout = 0
                            } catch (_: Exception) {
                            }
                        }
                    )
                } finally {
                    runCatching { sslSocket.close() }
                }
            } catch (e: SSLHandshakeException) {
                val caTrustConfirmed = isSystemCaVerified() || settings.caCertInstalledConfirmed
                val allowPinRecord = settings.autoBypassCertPinning &&
                    certPinningBypassManager.isAutoPinRecordingAllowed(appPackage, caTrustConfirmed)
                if (allowPinRecord) {
                    val reason = e.message ?: "SSLHandshakeException"
                    certPinningBypassManager.recordPinningFailure(appPackage, sni, reason)
                    statsSink.recordBypassHost(
                        type = "CERT_PINNING",
                        host = sni,
                        appPackage = appPackage,
                        reason = reason
                    )
                } else if (requestsCompleted == 0) {
                    statsSink.recordEvent(
                        appPackage = appPackage,
                        host = sni,
                        action = "PROXY_ERROR",
                        reason = "Client TLS handshake: ${e.message?.take(120) ?: "SSLHandshakeException"}",
                        requestsDelta = 1L
                    )
                }
            } catch (e: Exception) {
                val isPinningError = e is SSLException || e is EOFException || e is SocketException
                val caTrustConfirmed = isSystemCaVerified() || settings.caCertInstalledConfirmed
                if (settings.autoBypassCertPinning &&
                    requestsCompleted == 0 &&
                    isPinningError &&
                    certPinningBypassManager.isAutoPinRecordingAllowed(appPackage, caTrustConfirmed)
                ) {
                    val reason = e.message ?: e::class.java.simpleName
                    certPinningBypassManager.recordPinningFailure(appPackage, sni, reason)
                    statsSink.recordBypassHost(
                        type = "CERT_PINNING",
                        host = sni,
                        appPackage = appPackage,
                        reason = reason
                    )
                }
                if (requestsCompleted == 0) {
                    statsSink.recordEvent(
                        appPackage = appPackage,
                        host = sni,
                        action = "PROXY_ERROR",
                        reason = "${e.javaClass.simpleName}: ${e.message?.take(120) ?: "mitm error"}",
                        requestsDelta = 1L
                    )
                }
            }
        }
    }

    private fun rawPassthrough(
        client: Socket,
        initialBytes: ByteArray,
        initialLen: Int,
        clientIn: InputStream,
        clientOut: OutputStream,
        targetHost: String,
        targetPort: Int,
        appPackage: String,
        sni: String,
        isPlaintextHttp: Boolean
    ) {
        val candidates = buildList {
            add(targetHost)
            for (alt in resolveAlternateIps(sni)) {
                val addr = alt.hostAddress ?: continue
                if (addr != targetHost && !contains(addr)) {
                    add(addr)
                }
            }
        }
        var upstream: Socket? = null
        var lastError: Exception? = null
        try {
            client.tcpNoDelay = true
            for ((idx, candidate) in candidates.withIndex()) {
                val sock = Socket()
                try {
                    sock.tcpNoDelay = true
                    if (!protectSocket(sock)) {
                        runCatching { sock.close() }
                        lastError = IOException("protectSocket failed for $candidate:$targetPort")
                        continue
                    }
                    val timeout = if (idx == 0) FIRST_CONNECT_TIMEOUT_MS else CONNECT_TIMEOUT_MS
                    sock.connect(InetSocketAddress(candidate, targetPort), timeout)
                    upstream = sock
                    break
                } catch (e: Exception) {
                    lastError = e
                    runCatching { sock.close() }
                }
            }
            val connected = upstream
            if (connected == null) {
                statsSink.recordEvent(
                    appPackage = appPackage,
                    host = sni,
                    action = "PASSTHROUGH_ERROR",
                    reason = "${lastError?.javaClass?.simpleName ?: "ConnectError"}: ${lastError?.message?.take(120) ?: "All upstream candidates failed"}",
                    requestsDelta = 1L
                )
                if (isPlaintextHttp) {
                    runCatching {
                        clientOut.write(
                            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .toByteArray(StandardCharsets.ISO_8859_1)
                        )
                        clientOut.flush()
                    }
                } else {
                    runCatching { client.setSoLinger(true, 0) }
                }
                return
            }
            connected.use { up ->
                val upIn = up.getInputStream()
                val upOut = up.getOutputStream()
                if (initialLen > 0) {
                    upOut.write(initialBytes, 0, initialLen)
                    upOut.flush()
                }

                val t1 = Thread {
                    val buf = ByteArray(8192)
                    try {
                        while (true) {
                            val n = clientIn.read(buf)
                            if (n == -1) break
                            if (n > 0) {
                                upOut.write(buf, 0, n)
                                upOut.flush()
                            }
                        }
                    } catch (_: Exception) {
                    } finally {
                        try {
                            up.shutdownOutput()
                        } catch (_: Exception) {
                        }
                    }
                }
                t1.start()

                val buf = ByteArray(8192)
                try {
                    while (true) {
                        val n = upIn.read(buf)
                        if (n == -1) break
                        if (n > 0) {
                            clientOut.write(buf, 0, n)
                            clientOut.flush()
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    try {
                        client.shutdownOutput()
                    } catch (_: Exception) {
                    }
                }

                t1.join(250)
            }
        } catch (e: Exception) {
            runCatching { upstream?.close() }
            statsSink.recordEvent(
                appPackage = appPackage,
                host = sni,
                action = "PASSTHROUGH_ERROR",
                reason = "${e.javaClass.simpleName}: ${e.message?.take(120) ?: "passthrough error"}",
                requestsDelta = 1L
            )
        }
    }

    private fun extractHttpHostFromPeek(data: ByteArray, length: Int): String? {
        val text = String(data, 0, minOf(length, data.size), StandardCharsets.ISO_8859_1)
        val lines = text.split("\r\n", "\n")
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) break
            val colon = line.indexOf(':')
            if (colon > 0 && line.substring(0, colon).trim().equals("Host", ignoreCase = true)) {
                return HttpTrafficOptimizer.parseHostFromHeader(line.substring(colon + 1)).takeIf { it.isNotEmpty() }
            }
        }
        return null
    }

    companion object {
        private const val PEEK_BUFFER_SIZE = 16384 + 5
        private const val FIRST_CONNECT_TIMEOUT_MS = 5_000
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val CLIENT_IDLE_TIMEOUT_MS = 90_000
    }
}
