package com.pourdata.app.proxy

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Build
import com.pourdata.app.cloudflare.CertPinningBypassManager
import com.pourdata.app.cloudflare.CloudflareBypassDetector
import com.pourdata.app.data.AppSettings
import com.pourdata.app.data.SettingsRepository
import com.pourdata.app.data.StatsRepository
import com.pourdata.app.localcdn.LocalCdnEngine
import com.pourdata.app.rules.HeaderOptimizer
import com.pourdata.app.rules.UrlTrackingParamStripper
import com.pourdata.app.rules.WebFontFilter
import com.pourdata.app.vpn.connectProtectedUpstream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

internal fun StatsRepository.asTrafficStatsSink(): TrafficStatsSink = object : TrafficStatsSink {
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
        this@asTrafficStatsSink.recordEvent(
            appPackage = appPackage,
            host = host,
            path = path,
            action = action,
            reason = reason,
            bytesSaved = bytesSaved,
            latencySavedMs = latencySavedMs,
            trackersDelta = trackersDelta,
            localCdnDelta = localCdnDelta,
            fontsDelta = fontsDelta,
            paramsDelta = paramsDelta,
            cacheDelta = cacheDelta,
            requestsDelta = requestsDelta,
            headersDelta = headersDelta
        )
    }

    override fun recordBypassHost(
        type: String,
        host: String,
        appPackage: String,
        reason: String
    ) {
        this@asTrafficStatsSink.recordBypassHost(type, host, appPackage, reason)
    }
}

interface TrafficStatsSink {
    fun recordEvent(
        appPackage: String,
        host: String,
        path: String = "",
        action: String,
        reason: String = "",
        bytesSaved: Long = 0L,
        latencySavedMs: Long = 0L,
        trackersDelta: Long = 0L,
        localCdnDelta: Long = 0L,
        fontsDelta: Long = 0L,
        paramsDelta: Long = 0L,
        cacheDelta: Long = 0L,
        requestsDelta: Long = 0L,
        headersDelta: Long = 0L
    )

    fun recordBypassHost(type: String, host: String, appPackage: String, reason: String)
}

class HttpTrafficOptimizer(
    private val cloudflareBypassDetector: CloudflareBypassDetector,
    private val certPinningBypassManager: CertPinningBypassManager,
    private val localCdnEngine: LocalCdnEngine,
    private val webFontFilter: WebFontFilter,
    private val responseCache: LocalResponseCache,
    private val settingsProvider: () -> AppSettings,
    private val statsSink: TrafficStatsSink,
    private val protectSocket: (Socket) -> Boolean,
    private val resolveAlternateIps: (String) -> List<InetAddress> = { emptyList() },
    private val upstreamSslSocketFactoryProvider: () -> SSLSocketFactory = { SSLSocketFactory.getDefault() as SSLSocketFactory },
    private val isHostBlocked: (String) -> Boolean = { false }
) {

    constructor(
        cloudflareBypassDetector: CloudflareBypassDetector,
        certPinningBypassManager: CertPinningBypassManager,
        localCdnEngine: LocalCdnEngine,
        webFontFilter: WebFontFilter,
        responseCache: LocalResponseCache,
        settingsRepository: SettingsRepository,
        statsRepository: StatsRepository,
        protectSocket: (Socket) -> Boolean,
        resolveAlternateIps: (String) -> List<InetAddress> = { emptyList() },
        upstreamSslSocketFactoryProvider: () -> SSLSocketFactory = { SSLSocketFactory.getDefault() as SSLSocketFactory },
        isHostBlocked: (String) -> Boolean = { false }
    ) : this(
        cloudflareBypassDetector = cloudflareBypassDetector,
        certPinningBypassManager = certPinningBypassManager,
        localCdnEngine = localCdnEngine,
        webFontFilter = webFontFilter,
        responseCache = responseCache,
        settingsProvider = { settingsRepository.settings.value },
        statsSink = statsRepository.asTrafficStatsSink(),
        protectSocket = protectSocket,
        resolveAlternateIps = resolveAlternateIps,
        upstreamSslSocketFactoryProvider = upstreamSslSocketFactoryProvider,
        isHostBlocked = isHostBlocked
    )

    private val headerOptimizer = HeaderOptimizer()

    fun handleHttpSession(
        clientIn: InputStream,
        clientOut: OutputStream,
        targetHost: String,
        targetPort: Int,
        isTls: Boolean,
        appPackage: String,
        upstreamIp: String = targetHost,
        onUpgradeToRaw: (() -> Unit)? = null
    ): Int {
        var requestsProcessed = 0
        while (true) {
            val readResult = try {
                readHttpRequest(clientIn, clientOut)
            } catch (e: Exception) {
                if (e !is EOFException && e !is SocketTimeoutException && requestsProcessed == 0) {
                    statsSink.recordEvent(
                        appPackage = appPackage,
                        host = targetHost,
                        action = "PROXY_ERROR",
                        reason = "${e.javaClass.simpleName}: ${e.message?.take(120) ?: "client read error"}",
                        requestsDelta = 1L
                    )
                }
                break
            }
            val request = when (readResult) {
                is HttpRequestReadResult.Eof -> break
                is HttpRequestReadResult.TooLarge -> {
                    runCatching {
                        writeHttpResponse(
                            clientOut,
                            "HTTP/1.1 431 Request Header Fields Too Large",
                            linkedMapOf("Content-Length" to "0", "Connection" to "close"),
                            ByteArray(0)
                        )
                    }
                    statsSink.recordEvent(
                        appPackage = appPackage,
                        host = targetHost,
                        action = "PROXY_ERROR",
                        reason = "Request headers exceed ${MAX_HEADER_BYTES / 1024} KB",
                        requestsDelta = 1L
                    )
                    break
                }
                is HttpRequestReadResult.Malformed -> {
                    runCatching {
                        writeHttpResponse(
                            clientOut,
                            "HTTP/1.1 400 Bad Request",
                            linkedMapOf("Content-Length" to "0", "Connection" to "close"),
                            ByteArray(0)
                        )
                    }
                    statsSink.recordEvent(
                        appPackage = appPackage,
                        host = targetHost,
                        action = "PROXY_ERROR",
                        reason = "Malformed HTTP request",
                        requestsDelta = 1L
                    )
                    break
                }
                is HttpRequestReadResult.Success -> readResult.request
            }
            requestsProcessed++
            val clientWantsClose = getHeaderCI(request.headers, "Connection")
                ?.contains("close", ignoreCase = true) == true
            val clientConnectionHeader = if (clientWantsClose) "close" else "keep-alive"

            val hostHeader = getHeaderCI(request.headers, "Host")
                ?.let { parseHostFromHeader(it) }
                ?.takeIf { it.isNotEmpty() }
                ?: targetHost

            var path = request.path
            val scheme = if (isTls) "https" else "http"
            var upstreamSocket: Socket? = null
            var shouldCloseAfterResponse = clientWantsClose
            var responseWritten = false
            try {
                val settings = settingsProvider()

            // 1. Strip tracking params on GET
            if (settings.urlParamStripperEnabled && request.method.equals("GET", ignoreCase = true)) {
                val fullUrl = "$scheme://$hostHeader$path"
                val stripped = UrlTrackingParamStripper.stripTrackingParams(fullUrl)
                if (stripped.strippedCount > 0) {
                    val idx = stripped.cleanedUrl.indexOf(hostHeader)
                    if (idx >= 0) {
                        val afterHost = stripped.cleanedUrl.substring(idx + hostHeader.length)
                        path = if (afterHost.startsWith("/")) afterHost else "/$afterHost"
                    }
                    statsSink.recordEvent(
                        appPackage = appPackage,
                        host = hostHeader,
                        path = path,
                        action = "PARAMS_STRIPPED",
                        reason = "Removed ${stripped.strippedCount} tracking params",
                        paramsDelta = stripped.strippedCount.toLong()
                    )
                }
            }

            // 2. HTTP/HTTPS tracker & ad blocking (covers requests even when Private DNS/DoT bypasses UDP/53)
            if (settings.dnsAdBlockerEnabled && isHostBlocked(hostHeader)) {
                val cleanPath = path.substringBefore('?').substringBefore('#').lowercase()
                val (statusLine, contentType) = when {
                    cleanPath.endsWith(".js") || cleanPath.endsWith(".mjs") ->
                        "HTTP/1.1 200 OK" to "application/javascript; charset=utf-8"
                    cleanPath.endsWith(".css") ->
                        "HTTP/1.1 200 OK" to "text/css; charset=utf-8"
                    else ->
                        "HTTP/1.1 204 No Content" to null
                }
                val headers = linkedMapOf(
                    "Access-Control-Allow-Origin" to "*",
                    "Content-Length" to "0",
                    "X-PourData-Action" to "tracker-blocked",
                    "Connection" to clientConnectionHeader
                )
                if (contentType != null) {
                    headers["Content-Type"] = contentType
                }
                writeHttpResponse(clientOut, statusLine, headers, ByteArray(0))
                responseWritten = true
                statsSink.recordEvent(
                    appPackage = appPackage,
                    host = hostHeader,
                    path = path,
                    action = "BLOCKED",
                    reason = "HTTP tracker blocked",
                    bytesSaved = BLOCKED_TRACKER_ESTIMATED_BYTES,
                    latencySavedMs = 30L,
                    trackersDelta = 1L,
                    requestsDelta = 1L
                )
                if (clientWantsClose) break
                continue
            }

            // 3. LocalCDN hit (0 upstream bytes) for OPTIONS, GET, HEAD
            if (settings.localCdnEnabled) {
                if (request.method.equals("OPTIONS", ignoreCase = true) &&
                    localCdnEngine.isKnownCdnHost(hostHeader)
                ) {
                    val headers = linkedMapOf(
                        "Access-Control-Allow-Origin" to "*",
                        "Access-Control-Allow-Methods" to "GET, HEAD, OPTIONS",
                        "Access-Control-Allow-Headers" to "*",
                        "Content-Length" to "0",
                        "Connection" to clientConnectionHeader
                    )
                    writeHttpResponse(clientOut, "HTTP/1.1 204 No Content", headers, ByteArray(0))
                    responseWritten = true
                    statsSink.recordEvent(
                        appPackage = appPackage,
                        host = hostHeader,
                        path = path,
                        action = "LOCAL_CDN_HIT",
                        reason = "CORS preflight",
                        latencySavedMs = 30L,
                        localCdnDelta = 1L,
                        requestsDelta = 1L
                    )
                    if (clientWantsClose) break
                    continue
                }

                if (request.method.equals("GET", ignoreCase = true) ||
                    request.method.equals("HEAD", ignoreCase = true)
                ) {
                    val cdnResp = localCdnEngine.serve(hostHeader, path)
                    if (cdnResp != null) {
                        val headers = LinkedHashMap<String, String>()
                        for ((k, v) in cdnResp.headers) {
                            setHeaderCI(headers, k, v)
                        }
                        val outBody = if (request.method.equals("HEAD", ignoreCase = true)) ByteArray(0) else cdnResp.body
                        setHeaderCI(headers, "Content-Type", cdnResp.contentType)
                        setHeaderCI(headers, "Content-Length", cdnResp.body.size.toString())
                        setHeaderCI(headers, "Access-Control-Allow-Origin", "*")
                        setHeaderCI(headers, "X-PourData-Source", "local-cdn")
                        setHeaderCI(headers, "Connection", clientConnectionHeader)
                        writeHttpResponse(clientOut, "HTTP/1.1 200 OK", headers, outBody)
                        responseWritten = true
                        statsSink.recordEvent(
                            appPackage = appPackage,
                            host = hostHeader,
                            path = path,
                            action = "LOCAL_CDN_HIT",
                            reason = cdnResp.libraryName,
                            bytesSaved = cdnResp.body.size.toLong(),
                            latencySavedMs = 45L,
                            localCdnDelta = 1L,
                            requestsDelta = 1L
                        )
                        if (clientWantsClose) break
                        continue
                    }
                }
            }

            // 3. WebFont dropper
            if (settings.webFontDropperEnabled && request.method.equals("GET", ignoreCase = true)) {
                val acceptHeader = getHeaderCI(request.headers, "Accept")
                val fontDecision = webFontFilter.evaluate(
                    url = if (isTls) "https://$hostHeader$path" else "http://$hostHeader$path",
                    acceptHeader = acceptHeader,
                    keepIconFonts = settings.keepIconFonts
                )
                if (fontDecision.shouldDrop) {
                    val headers = linkedMapOf(
                        "Content-Length" to "0",
                        "X-PourData-Action" to "font-dropped",
                        "Connection" to clientConnectionHeader
                    )
                    writeHttpResponse(clientOut, "HTTP/1.1 204 No Content", headers, ByteArray(0))
                    responseWritten = true
                    statsSink.recordEvent(
                        appPackage = appPackage,
                        host = hostHeader,
                        path = path,
                        action = "FONT_DROPPED",
                        reason = fontDecision.reason,
                        bytesSaved = 32_768L,
                        latencySavedMs = 30L,
                        fontsDelta = 1L,
                        requestsDelta = 1L
                    )
                    if (clientWantsClose) break
                    continue
                }
            }

            val cacheKey = "$scheme://$hostHeader$path"

            // 4. LocalResponseCache hit
            if (settings.localResponseCacheEnabled && request.method.equals("GET", ignoreCase = true)) {
                val cached = responseCache.get(cacheKey)
                if (cached != null) {
                    val outHeaders = LinkedHashMap(cached.headers)
                    removeHeaderCI(outHeaders, "Transfer-Encoding")
                    setHeaderCI(outHeaders, "Content-Length", cached.body.size.toString())
                    setHeaderCI(outHeaders, "X-PourData-Cache", "HIT")
                    setHeaderCI(outHeaders, "Connection", clientConnectionHeader)
                    writeHttpResponse(clientOut, cached.statusLine, outHeaders, cached.body)
                    responseWritten = true
                    statsSink.recordEvent(
                        appPackage = appPackage,
                        host = hostHeader,
                        path = path,
                        action = "CACHE_HIT",
                        reason = "Served from LocalResponseCache",
                        bytesSaved = cached.body.size.toLong(),
                        latencySavedMs = 35L,
                        cacheDelta = 1L,
                        requestsDelta = 1L
                    )
                    if (clientWantsClose) break
                    continue
                }
            }

            // 5. Cloudflare request-level check
            val isCloudflareRequestBypass = settings.autoBypassCloudflare &&
                cloudflareBypassDetector.shouldBypassRequest(hostHeader, path, request.headers)
            if (isCloudflareRequestBypass) {
                statsSink.recordBypassHost(
                    type = "CLOUDFLARE",
                    host = hostHeader,
                    appPackage = appPackage,
                    reason = "Cloudflare request challenge/cookie"
                )
            }

            // 6. Optimize headers (preserving native User-Agent and Upgrade/WebSocket headers)
            val isUpgradeRequest = isWebSocketOrUpgradeRequest(request.headers)
            val outboundHeaders = if (settings.headerOptimizationEnabled && !isCloudflareRequestBypass && !isUpgradeRequest) {
                headerOptimizer.optimizeRequestHeaders(
                    headers = request.headers,
                    path = path,
                    enableSaveData = true,
                    enableModernImageAccept = true
                ).toMutableMap()
            } else {
                request.headers.toMutableMap()
            }
            if (!isUpgradeRequest) {
                setHeaderCI(outboundHeaders, "Connection", "close")
                val clientAcceptEncoding = getHeaderCI(request.headers, "Accept-Encoding")
                removeHeaderCI(outboundHeaders, "Accept-Encoding")
                if (clientAcceptEncoding != null && clientAcceptEncoding.contains("gzip", ignoreCase = true)) {
                    setHeaderCI(outboundHeaders, "Accept-Encoding", "gzip")
                }
            }
            if (settings.dropQuicInDeepMode) {
                removeHeaderCI(outboundHeaders, "Alt-Used")
            }
            removeHeaderCI(outboundHeaders, "Proxy-Connection")
            removeHeaderCI(outboundHeaders, "Keep-Alive")
            removeHeaderCI(outboundHeaders, "Expect")
            if (request.wasChunked || request.body.isNotEmpty() || getHeaderCI(request.headers, "Transfer-Encoding") != null) {
                removeHeaderCI(outboundHeaders, "Transfer-Encoding")
                setHeaderCI(outboundHeaders, "Content-Length", request.body.size.toString())
            }

            // 7. Forward upstream (primary IP first; lazy alternate IP fallback only on connect failure)
            val primaryIp = upstreamIp.ifBlank { targetHost }
            val connectedSocket = connectProtectedUpstream(
                primaryIp = primaryIp,
                port = targetPort,
                fallbackHost = hostHeader,
                protectSocket = protectSocket,
                resolveAlternateIps = resolveAlternateIps,
                firstAttemptTimeoutMs = FIRST_CONNECT_TIMEOUT_MS,
                connectTimeoutMs = CONNECT_TIMEOUT_MS,
                readTimeoutMs = READ_TIMEOUT_MS
            )
            upstreamSocket = connectedSocket

                val finalSocket: Socket = if (isTls) {
                    val sslSocket = upstreamSslSocketFactoryProvider()
                        .createSocket(connectedSocket, hostHeader, targetPort, true) as SSLSocket
                    val params = sslSocket.sslParameters
                    params.endpointIdentificationAlgorithm = "HTTPS"
                    if (!CaCertificateManager.isIpLiteral(hostHeader)) {
                        params.serverNames = listOf(SNIHostName(hostHeader))
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        params.applicationProtocols = arrayOf("http/1.1")
                    }
                    sslSocket.sslParameters = params
                    sslSocket.startHandshake()
                    sslSocket
                } else {
                    connectedSocket
                }

                finalSocket.use { sock ->
                    val upOut = sock.getOutputStream()
                    val upIn = sock.getInputStream()

                    val reqLine = "${request.method} $path ${request.httpVersion}\r\n"
                    val headerText = buildString {
                        append(reqLine)
                        for ((k, v) in outboundHeaders) {
                            append(k).append(": ").append(v).append("\r\n")
                        }
                        append("\r\n")
                    }
                    upOut.write(headerText.toByteArray(StandardCharsets.ISO_8859_1))
                    if (request.body.isNotEmpty()) {
                        upOut.write(request.body)
                    }
                    upOut.flush()

                    var responseHead = readHttpResponseHead(upIn)
                    while (responseHead != null && responseHead.statusCode in 100..199 && responseHead.statusCode != 101) {
                        writeHttpResponseHead(clientOut, responseHead.statusLine, responseHead.headers)
                        clientOut.flush()
                        responseHead = readHttpResponseHead(upIn)
                    }
                    if (responseHead == null) {
                        throw IOException("Upstream closed without response headers ($hostHeader)")
                    }

                    // Handle 101 Switching Protocols (WebSockets / Upgrade) -> bidirectional raw relay
                    if (responseHead.statusCode == 101) {
                        val upgradeHeaders = LinkedHashMap(responseHead.headers)
                        writeHttpResponseHead(clientOut, responseHead.statusLine, upgradeHeaders)
                        clientOut.flush()
                        responseWritten = true
                        shouldCloseAfterResponse = true
                        statsSink.recordEvent(
                            appPackage = appPackage,
                            host = hostHeader,
                            path = path,
                            action = "PASSTHROUGH",
                            reason = "WebSocket / Upgrade 101",
                            requestsDelta = 1L
                        )
                        try {
                            sock.soTimeout = 0
                        } catch (_: Exception) {
                        }
                        try {
                            onUpgradeToRaw?.invoke()
                        } catch (_: Exception) {
                        }
                        relayBidirectionalRaw(clientIn, clientOut, upIn, upOut, sock)
                        return@use
                    }

                    // Inspect for Cloudflare protection
                    val multiHeaders = responseHead.headers.mapValues { listOf(it.value) }
                    if (settings.autoBypassCloudflare &&
                        cloudflareBypassDetector.inspectResponse(hostHeader, responseHead.statusCode, multiHeaders)
                    ) {
                        statsSink.recordBypassHost(
                            type = "CLOUDFLARE",
                            host = hostHeader,
                            appPackage = appPackage,
                            reason = "Cloudflare response header/status ${responseHead.statusCode}"
                        )
                    }

                    val finalHeaders = LinkedHashMap(responseHead.headers)
                    if (settings.dropQuicInDeepMode) {
                        removeHeaderCI(finalHeaders, "Alt-Svc")
                    }

                    val isBodiless = request.method.equals("HEAD", ignoreCase = true) ||
                        responseHead.statusCode in 100..199 ||
                        responseHead.statusCode == 204 ||
                        responseHead.statusCode == 304

                    if (isBodiless) {
                        removeHeaderCI(finalHeaders, "Transfer-Encoding")
                        setHeaderCI(finalHeaders, "Connection", clientConnectionHeader)
                        writeHttpResponse(clientOut, responseHead.statusLine, finalHeaders, ByteArray(0))
                        responseWritten = true
                        recordResponseStats(
                            isCloudflareRequestBypass = isCloudflareRequestBypass,
                            imageRecompressed = false,
                            headerOptEnabled = settings.headerOptimizationEnabled,
                            appPackage = appPackage,
                            hostHeader = hostHeader,
                            path = path,
                            method = request.method,
                            statusCode = responseHead.statusCode
                        )
                        return@use
                    }

                    val contentType = getHeaderCI(responseHead.headers, "Content-Type")
                    val rangeHeader = getHeaderCI(request.headers, "Range")
                    val isStreaming = certPinningBypassManager.isStreamingMedia(contentType, rangeHeader)
                    val isSse = contentType?.contains("text/event-stream", ignoreCase = true) == true
                    val isChunked = responseHead.headers.entries.any {
                        it.key.equals("Transfer-Encoding", ignoreCase = true) &&
                            it.value.contains("chunked", ignoreCase = true)
                    }
                    val contentLength = getHeaderCI(responseHead.headers, "Content-Length")?.toLongOrNull()

                    val needsHtmlSri = settings.localCdnEnabled &&
                        !isCloudflareRequestBypass &&
                        responseHead.statusCode == 200 &&
                        contentType?.contains("text/html", ignoreCase = true) == true
                    val needsImageRecompress = settings.imageRecompressionEnabled &&
                        !isCloudflareRequestBypass &&
                        !isStreaming &&
                        responseHead.statusCode == 200 &&
                        contentType != null &&
                        isRecompressibleImage(contentType)
                    val responseHasSetCookie = responseHead.headers.keys.any { it.equals("Set-Cookie", ignoreCase = true) }
                    val responseCacheControl = getHeaderCI(responseHead.headers, "Cache-Control")?.lowercase().orEmpty()
                    val responseNoCache = responseCacheControl.contains("no-store") ||
                        responseCacheControl.contains("private") ||
                        responseCacheControl.contains("max-age=0")
                    val canCache = settings.localResponseCacheEnabled &&
                        !isCloudflareRequestBypass &&
                        !isStreaming &&
                        !isSse &&
                        !responseHasSetCookie &&
                        !responseNoCache &&
                        request.method.equals("GET", ignoreCase = true) &&
                        responseHead.statusCode == 200 &&
                        (contentLength == null || contentLength in 1L..MAX_BUFFER_BODY_BYTES.toLong())

                    val shouldBuffer = !isStreaming &&
                        !isSse &&
                        (needsHtmlSri || needsImageRecompress || canCache) &&
                        (contentLength == null || contentLength <= MAX_BUFFER_BODY_BYTES.toLong())

                    var imageRecompressed = false

                    if (shouldBuffer) {
                        val buffered = readBodyBounded(upIn, isChunked, contentLength, MAX_BUFFER_BODY_BYTES)
                        if (!buffered.overflowed) {
                            var finalBody = buffered.bytes

                            // HTML SRI stripping when LocalCDN is enabled
                            if (needsHtmlSri && finalBody.isNotEmpty()) {
                                val contentEncoding = getHeaderCI(finalHeaders, "Content-Encoding")
                                val isGzip = contentEncoding?.contains("gzip", ignoreCase = true) == true
                                val plainHtmlBytes = if (isGzip) gunzipBytes(finalBody) else finalBody
                                if (plainHtmlBytes != null) {
                                    val html = String(plainHtmlBytes, StandardCharsets.UTF_8)
                                    val strippedHtml = stripCdnIntegrityAttributes(html, localCdnEngine.cdnHosts())
                                    if (strippedHtml != html) {
                                        val updatedPlain = strippedHtml.toByteArray(StandardCharsets.UTF_8)
                                        val updatedBody = if (isGzip) gzipBytes(updatedPlain) else updatedPlain
                                        if (updatedBody != null) {
                                            finalBody = updatedBody
                                        }
                                    }
                                }
                            }

                            // Optional image recompression
                            if (needsImageRecompress &&
                                contentType != null &&
                                finalBody.size > MIN_IMAGE_RECOMPRESS_BYTES
                            ) {
                                val recompressed = recompressImage(finalBody, contentType)
                                if (recompressed != null && recompressed.size < finalBody.size) {
                                    val saved = (finalBody.size - recompressed.size).toLong()
                                    finalBody = recompressed
                                    setHeaderCI(finalHeaders, "Content-Length", finalBody.size.toString())
                                    setHeaderCI(finalHeaders, "X-PourData-Image-Saved", saved.toString())
                                    imageRecompressed = true
                                    statsSink.recordEvent(
                                        appPackage = appPackage,
                                        host = hostHeader,
                                        path = path,
                                        action = "IMAGE_RECOMPRESSED",
                                        reason = contentType,
                                        bytesSaved = saved,
                                        requestsDelta = 1L
                                    )
                                }
                            }

                            // Store in LocalResponseCache if cacheable
                            if (settings.localResponseCacheEnabled &&
                                !isCloudflareRequestBypass &&
                                !isStreaming &&
                                request.method.equals("GET", ignoreCase = true) &&
                                responseHead.statusCode == 200 &&
                                finalBody.size <= MAX_BUFFER_BODY_BYTES
                            ) {
                                responseCache.put(cacheKey, responseHead.statusLine, finalHeaders, finalBody)
                            }

                            removeHeaderCI(finalHeaders, "Transfer-Encoding")
                            setHeaderCI(finalHeaders, "Content-Length", finalBody.size.toString())
                            setHeaderCI(finalHeaders, "Connection", clientConnectionHeader)
                            writeHttpResponse(clientOut, responseHead.statusLine, finalHeaders, finalBody)
                            responseWritten = true
                        } else {
                            // Overflowed bounded buffer -> flush headers + buffered prefix and stream remainder
                            if (isChunked) {
                                removeHeaderCI(finalHeaders, "Content-Length")
                                setHeaderCI(finalHeaders, "Transfer-Encoding", "chunked")
                                setHeaderCI(finalHeaders, "Connection", clientConnectionHeader)
                                writeHttpResponseHead(clientOut, responseHead.statusLine, finalHeaders)
                                responseWritten = true
                                if (buffered.bytes.isNotEmpty()) {
                                    writeChunkFrame(clientOut, buffered.bytes, buffered.bytes.size)
                                }
                                if (buffered.remainingCurrentChunk > 0) {
                                    streamFixedBytesAsChunked(upIn, clientOut, buffered.remainingCurrentChunk.toLong())
                                    readLine(upIn) // trailing CRLF after partial chunk
                                }
                                streamChunkedBody(upIn, clientOut)
                            } else {
                                removeHeaderCI(finalHeaders, "Transfer-Encoding")
                                removeHeaderCI(finalHeaders, "Content-Length")
                                setHeaderCI(finalHeaders, "Connection", "close")
                                shouldCloseAfterResponse = true
                                writeHttpResponseHead(clientOut, responseHead.statusLine, finalHeaders)
                                responseWritten = true
                                if (buffered.bytes.isNotEmpty()) {
                                    clientOut.write(buffered.bytes)
                                    clientOut.flush()
                                }
                                streamUntilEof(upIn, clientOut)
                            }
                        }
                    } else {
                        // Direct streaming (SSE, streaming media, large downloads, non-HTML/non-image)
                        if (isSse) {
                            try {
                                sock.soTimeout = 0
                            } catch (_: Exception) {
                            }
                        }
                        when {
                            isChunked -> {
                                removeHeaderCI(finalHeaders, "Content-Length")
                                setHeaderCI(finalHeaders, "Transfer-Encoding", "chunked")
                                setHeaderCI(finalHeaders, "Connection", clientConnectionHeader)
                                writeHttpResponseHead(clientOut, responseHead.statusLine, finalHeaders)
                                clientOut.flush()
                                responseWritten = true
                                streamChunkedBody(upIn, clientOut)
                            }
                            contentLength != null && contentLength >= 0L -> {
                                removeHeaderCI(finalHeaders, "Transfer-Encoding")
                                setHeaderCI(finalHeaders, "Content-Length", contentLength.toString())
                                setHeaderCI(finalHeaders, "Connection", clientConnectionHeader)
                                writeHttpResponseHead(clientOut, responseHead.statusLine, finalHeaders)
                                clientOut.flush()
                                responseWritten = true
                                streamFixedBytes(upIn, clientOut, contentLength)
                            }
                            else -> {
                                removeHeaderCI(finalHeaders, "Transfer-Encoding")
                                removeHeaderCI(finalHeaders, "Content-Length")
                                setHeaderCI(finalHeaders, "Connection", "close")
                                shouldCloseAfterResponse = true
                                writeHttpResponseHead(clientOut, responseHead.statusLine, finalHeaders)
                                clientOut.flush()
                                responseWritten = true
                                streamUntilEof(upIn, clientOut)
                            }
                        }
                    }

                    recordResponseStats(
                        isCloudflareRequestBypass = isCloudflareRequestBypass,
                        imageRecompressed = imageRecompressed,
                        headerOptEnabled = settings.headerOptimizationEnabled,
                        appPackage = appPackage,
                        hostHeader = hostHeader,
                        path = path,
                        method = request.method,
                        statusCode = responseHead.statusCode
                    )
                }
            } catch (e: Exception) {
                try { upstreamSocket?.close() } catch (_: Exception) {}
                shouldCloseAfterResponse = true
                val lastFailureSummary = "${e.javaClass.simpleName}: ${e.message?.take(120) ?: "error"}"
                statsSink.recordEvent(
                    appPackage = appPackage,
                    host = hostHeader,
                    path = path,
                    action = "PROXY_ERROR",
                    reason = lastFailureSummary,
                    requestsDelta = 1L
                )
                if (!responseWritten) {
                    runCatching {
                        val errBody = "PourData 502 Bad Gateway ($hostHeader): $lastFailureSummary"
                            .toByteArray(StandardCharsets.UTF_8)
                        writeHttpResponse(
                            clientOut,
                            "HTTP/1.1 502 Bad Gateway",
                            linkedMapOf(
                                "Content-Type" to "text/plain; charset=utf-8",
                                "Content-Length" to errBody.size.toString(),
                                "X-PourData-Error" to lastFailureSummary,
                                "Connection" to "close"
                            ),
                            errBody
                        )
                    }
                }
            }
            if (shouldCloseAfterResponse) break
        }
        return requestsProcessed
    }

    private fun isRecompressibleImage(contentType: String): Boolean {
        val lower = contentType.lowercase()
        return lower.contains("image/jpeg") || lower.contains("image/jpg") || lower.contains("image/png")
    }

    private fun recompressImage(bytes: ByteArray, contentType: String): ByteArray? {
        return try {
            val bitmap = BitmapFactory.decodeByteArray(bytes, 0, bytes.size) ?: return null
            val out = ByteArrayOutputStream()
            val format = if (contentType.lowercase().contains("png")) {
                Bitmap.CompressFormat.PNG
            } else {
                Bitmap.CompressFormat.JPEG
            }
            bitmap.compress(format, 72, out)
            bitmap.recycle()
            out.toByteArray()
        } catch (_: Exception) {
            null
        }
    }

    private data class HttpRequest(
        val method: String,
        val path: String,
        val httpVersion: String,
        val headers: Map<String, String>,
        val body: ByteArray,
        val wasChunked: Boolean = false
    )

    private data class HttpResponseHead(
        val statusLine: String,
        val statusCode: Int,
        val headers: Map<String, String>
    )

    private data class BoundedBodyResult(
        val bytes: ByteArray,
        val overflowed: Boolean,
        val remainingCurrentChunk: Int = 0
    )

    private fun recordResponseStats(
        isCloudflareRequestBypass: Boolean,
        imageRecompressed: Boolean,
        headerOptEnabled: Boolean,
        appPackage: String,
        hostHeader: String,
        path: String,
        method: String,
        statusCode: Int
    ) {
        if (isCloudflareRequestBypass) {
            statsSink.recordEvent(
                appPackage = appPackage,
                host = hostHeader,
                path = path,
                action = "BYPASSED",
                reason = "Cloudflare request challenge/cookie",
                requestsDelta = 1L
            )
        } else if (!imageRecompressed) {
            if (headerOptEnabled) {
                statsSink.recordEvent(
                    appPackage = appPackage,
                    host = hostHeader,
                    path = path,
                    action = "OPTIMIZED",
                    reason = "$method $statusCode (Save-Data)",
                    requestsDelta = 1L,
                    headersDelta = 1L
                )
            } else {
                statsSink.recordEvent(
                    appPackage = appPackage,
                    host = hostHeader,
                    path = path,
                    action = "PASSTHROUGH",
                    reason = "$method $statusCode",
                    requestsDelta = 1L
                )
            }
        }
    }

    private fun relayBidirectionalRaw(
        clientIn: InputStream,
        clientOut: OutputStream,
        upIn: InputStream,
        upOut: OutputStream,
        upstreamSocket: Socket
    ) {
        val c2s = Thread {
            val buf = ByteArray(STREAM_BUFFER_BYTES)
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
                    if (upstreamSocket !is SSLSocket) {
                        upstreamSocket.shutdownOutput()
                    }
                } catch (_: Exception) {
                }
            }
        }
        c2s.start()

        val buf = ByteArray(STREAM_BUFFER_BYTES)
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
        }
        try {
            upstreamSocket.close()
        } catch (_: Exception) {
        }
        try {
            c2s.join(2_000)
        } catch (_: InterruptedException) {
        }
    }

    private sealed class HttpRequestReadResult {
        object Eof : HttpRequestReadResult()
        data class Success(val request: HttpRequest) : HttpRequestReadResult()
        object TooLarge : HttpRequestReadResult()
        object Malformed : HttpRequestReadResult()
    }

    private sealed class HeaderBlockResult {
        object Eof : HeaderBlockResult()
        object TooLarge : HeaderBlockResult()
        object Malformed : HeaderBlockResult()
        data class Success(val headerBlock: String) : HeaderBlockResult()
    }

    private fun readHttpRequest(input: InputStream, clientOut: OutputStream? = null): HttpRequestReadResult {
        val headerBlock = when (val res = readHeaderBlockResult(input, allowLeadingEmptyLines = true)) {
            is HeaderBlockResult.Eof -> return HttpRequestReadResult.Eof
            is HeaderBlockResult.TooLarge -> return HttpRequestReadResult.TooLarge
            is HeaderBlockResult.Malformed -> return HttpRequestReadResult.Malformed
            is HeaderBlockResult.Success -> res.headerBlock
        }
        val lines = headerBlock.split(Regex("\r?\n"))
        if (lines.isEmpty()) return HttpRequestReadResult.Malformed
        val parts = lines[0].split(' ', limit = 3)
        if (parts.size < 3 || parts[0].isBlank() || parts[1].isBlank() || !parts[2].startsWith("HTTP/")) {
            return HttpRequestReadResult.Malformed
        }

        val headers = LinkedHashMap<String, String>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            val colon = line.indexOf(':')
            if (colon > 0) {
                headers[line.substring(0, colon).trim()] = line.substring(colon + 1).trim()
            }
        }

        val isChunked = getHeaderCI(headers, "Transfer-Encoding")
            ?.contains("chunked", ignoreCase = true) == true
        val contentLength = headers.entries
            .firstOrNull { it.key.equals("Content-Length", ignoreCase = true) }
            ?.value?.toIntOrNull() ?: 0

        if (clientOut != null &&
            (isChunked || contentLength > 0) &&
            getHeaderCI(headers, "Expect")?.contains("100-continue", ignoreCase = true) == true
        ) {
            runCatching {
                clientOut.write("HTTP/1.1 100 Continue\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
                clientOut.flush()
            }
        }

        val body = when {
            isChunked -> readChunkedBody(input)
            contentLength > 0 -> readFixedBytes(input, contentLength)
            else -> ByteArray(0)
        }
        return HttpRequestReadResult.Success(HttpRequest(parts[0], parts[1], parts[2], headers, body, wasChunked = isChunked))
    }

    private fun readHttpResponseHead(input: InputStream): HttpResponseHead? {
        val headerBlock = readHeaderBlock(input) ?: return null
        val lines = headerBlock.split(Regex("\r?\n"))
        if (lines.isEmpty()) return null
        val statusLine = lines[0]
        val statusCode = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 200

        val headers = LinkedHashMap<String, String>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            val colon = line.indexOf(':')
            if (colon > 0) {
                headers[line.substring(0, colon).trim()] = line.substring(colon + 1).trim()
            }
        }
        return HttpResponseHead(statusLine, statusCode, headers)
    }

    private fun readBodyBounded(
        input: InputStream,
        isChunked: Boolean,
        contentLength: Long?,
        maxBytes: Int
    ): BoundedBodyResult {
        val out = ByteArrayOutputStream()
        if (isChunked) {
            while (true) {
                val sizeLine = readLine(input) ?: break
                val chunkSize = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: break
                if (chunkSize == 0) {
                    while (true) {
                        val trailer = readLine(input)
                        if (trailer.isNullOrEmpty()) break
                    }
                    break
                }
                val spaceLeft = maxBytes - out.size()
                if (chunkSize > spaceLeft) {
                    if (spaceLeft > 0) {
                        val partial = readFixedBytes(input, spaceLeft)
                        out.write(partial)
                    }
                    return BoundedBodyResult(
                        bytes = out.toByteArray(),
                        overflowed = true,
                        remainingCurrentChunk = chunkSize - maxOf(spaceLeft, 0)
                    )
                }
                out.write(readFixedBytes(input, chunkSize))
                readLine(input) // trailing CRLF
            }
            return BoundedBodyResult(bytes = out.toByteArray(), overflowed = false)
        }

        if (contentLength != null && contentLength >= 0L) {
            val toRead = minOf(contentLength, maxBytes.toLong()).toInt()
            val bytes = readFixedBytes(input, toRead)
            return BoundedBodyResult(bytes = bytes, overflowed = contentLength > maxBytes.toLong())
        }

        val buf = ByteArray(STREAM_BUFFER_BYTES)
        while (true) {
            val spaceLeft = maxBytes - out.size()
            if (spaceLeft <= 0) {
                val nextByte = input.read()
                if (nextByte == -1) {
                    return BoundedBodyResult(bytes = out.toByteArray(), overflowed = false)
                }
                out.write(nextByte)
                return BoundedBodyResult(bytes = out.toByteArray(), overflowed = true)
            }
            val n = input.read(buf, 0, minOf(buf.size, spaceLeft))
            if (n == -1) break
            if (n > 0) out.write(buf, 0, n)
        }
        return BoundedBodyResult(bytes = out.toByteArray(), overflowed = false)
    }

    private fun streamFixedBytes(input: InputStream, output: OutputStream, length: Long) {
        val buf = ByteArray(STREAM_BUFFER_BYTES)
        var remaining = length
        while (remaining > 0L) {
            val toRead = minOf(buf.size.toLong(), remaining).toInt()
            val n = input.read(buf, 0, toRead)
            if (n == -1) break
            if (n > 0) {
                output.write(buf, 0, n)
                output.flush()
                remaining -= n.toLong()
            }
        }
    }

    private fun streamFixedBytesAsChunked(input: InputStream, output: OutputStream, length: Long) {
        val buf = ByteArray(STREAM_BUFFER_BYTES)
        var remaining = length
        while (remaining > 0L) {
            val toRead = minOf(buf.size.toLong(), remaining).toInt()
            val n = input.read(buf, 0, toRead)
            if (n == -1) break
            if (n > 0) {
                writeChunkFrame(output, buf, n)
                remaining -= n.toLong()
            }
        }
    }

    private fun streamChunkedBody(input: InputStream, output: OutputStream) {
        while (true) {
            val sizeLine = readLine(input) ?: break
            val chunkSize = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: break
            if (chunkSize == 0) {
                while (true) {
                    val trailer = readLine(input)
                    if (trailer.isNullOrEmpty()) break
                }
                output.write("0\r\n\r\n".toByteArray(StandardCharsets.ISO_8859_1))
                output.flush()
                break
            }
            streamFixedBytesAsChunked(input, output, chunkSize.toLong())
            readLine(input) // trailing CRLF
        }
    }

    private fun writeChunkFrame(output: OutputStream, data: ByteArray, length: Int) {
        if (length <= 0) return
        val header = "${length.toString(16)}\r\n".toByteArray(StandardCharsets.ISO_8859_1)
        output.write(header)
        output.write(data, 0, length)
        output.write("\r\n".toByteArray(StandardCharsets.ISO_8859_1))
        output.flush()
    }

    private fun streamUntilEof(input: InputStream, output: OutputStream) {
        val buf = ByteArray(STREAM_BUFFER_BYTES)
        while (true) {
            val n = input.read(buf)
            if (n == -1) break
            if (n > 0) {
                output.write(buf, 0, n)
                output.flush()
            }
        }
    }

    private fun getHeaderCI(headers: Map<String, String>, name: String): String? {
        return headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value
    }

    private fun setHeaderCI(headers: MutableMap<String, String>, name: String, value: String) {
        removeHeaderCI(headers, name)
        headers[name] = value
    }

    private fun removeHeaderCI(headers: MutableMap<String, String>, name: String) {
        val it = headers.entries.iterator()
        while (it.hasNext()) {
            if (it.next().key.equals(name, ignoreCase = true)) {
                it.remove()
            }
        }
    }

    private fun gunzipBytes(bytes: ByteArray): ByteArray? {
        return try {
            GZIPInputStream(ByteArrayInputStream(bytes)).use { it.readBytes() }
        } catch (_: Exception) {
            null
        }
    }

    private fun gzipBytes(bytes: ByteArray): ByteArray? {
        return try {
            val out = ByteArrayOutputStream()
            GZIPOutputStream(out).use { it.write(bytes) }
            out.toByteArray()
        } catch (_: Exception) {
            null
        }
    }

    internal fun stripCdnIntegrityAttributes(html: String, cdnHosts: Set<String>): String {
        val tagRegex = Regex("<(?:script|link)\\b[^>]*>", RegexOption.IGNORE_CASE)
        val attrRegex = Regex(
            "\\s+(?:integrity|crossorigin)(?:\\s*=\\s*(?:\"[^\"]*\"|'[^']*'|[^\\s>]+))?(?=[\\s/>])",
            RegexOption.IGNORE_CASE
        )
        return tagRegex.replace(html) { match ->
            val tag = match.value
            val referencesCdn = cdnHosts.any { host -> tag.contains(host, ignoreCase = true) }
            if (referencesCdn) attrRegex.replace(tag, "") else tag
        }
    }

    private fun readHeaderBlock(input: InputStream): String? {
        return (readHeaderBlockResult(input, allowLeadingEmptyLines = false) as? HeaderBlockResult.Success)?.headerBlock
    }

    private fun readHeaderBlockResult(input: InputStream, allowLeadingEmptyLines: Boolean): HeaderBlockResult {
        val baos = ByteArrayOutputStream()
        var prev3 = 0
        var prev2 = 0
        var prev1 = 0
        var emptyLinesSkipped = 0
        while (true) {
            val b = input.read()
            if (b == -1) {
                return if (baos.size() == 0) HeaderBlockResult.Eof else HeaderBlockResult.Malformed
            }
            if (baos.size() == 0 && allowLeadingEmptyLines && emptyLinesSkipped < 4) {
                if (b == '\r'.code) {
                    val next = input.read()
                    if (next == -1) return HeaderBlockResult.Malformed
                    if (next == '\n'.code) {
                        emptyLinesSkipped++
                        continue
                    }
                    baos.write(b)
                    baos.write(next)
                    prev2 = b
                    prev1 = next
                    continue
                } else if (b == '\n'.code) {
                    emptyLinesSkipped++
                    continue
                }
            }
            baos.write(b)
            if ((prev3 == '\r'.code && prev2 == '\n'.code && prev1 == '\r'.code && b == '\n'.code) ||
                (prev1 == '\n'.code && b == '\n'.code)
            ) {
                break
            }
            prev3 = prev2
            prev2 = prev1
            prev1 = b
            if (baos.size() > MAX_HEADER_BYTES) return HeaderBlockResult.TooLarge
        }
        return HeaderBlockResult.Success(
            baos.toString(StandardCharsets.ISO_8859_1.name()).trimEnd('\r', '\n')
        )
    }

    private fun readFixedBytes(input: InputStream, length: Int): ByteArray {
        val buf = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val read = input.read(buf, offset, length - offset)
            if (read == -1) break
            offset += read
        }
        return if (offset == length) buf else buf.copyOf(offset)
    }

    private fun readChunkedBody(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        while (true) {
            val sizeLine = readLine(input) ?: break
            val chunkSize = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: break
            if (chunkSize == 0) {
                while (true) {
                    val trailer = readLine(input)
                    if (trailer.isNullOrEmpty()) break
                }
                break
            }
            out.write(readFixedBytes(input, chunkSize))
            readLine(input) // trailing CRLF
        }
        return out.toByteArray()
    }

    private fun readLine(input: InputStream): String? {
        val baos = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b == -1) return if (baos.size() == 0) null else baos.toString(StandardCharsets.ISO_8859_1.name())
            if (b == '\n'.code) break
            if (b != '\r'.code) baos.write(b)
        }
        return baos.toString(StandardCharsets.ISO_8859_1.name())
    }

    private fun writeHttpResponseHead(
        out: OutputStream,
        statusLine: String,
        headers: Map<String, String>
    ) {
        val headerText = buildString {
            append(statusLine).append("\r\n")
            for ((k, v) in headers) {
                append(k).append(": ").append(v).append("\r\n")
            }
            append("\r\n")
        }
        out.write(headerText.toByteArray(StandardCharsets.ISO_8859_1))
    }

    private fun writeHttpResponse(
        out: OutputStream,
        statusLine: String,
        headers: Map<String, String>,
        body: ByteArray
    ) {
        writeHttpResponseHead(out, statusLine, headers)
        if (body.isNotEmpty()) {
            out.write(body)
        }
        out.flush()
    }

    companion object {
        private const val FIRST_CONNECT_TIMEOUT_MS = 3_000
        private const val CONNECT_TIMEOUT_MS = 8_000
        private const val READ_TIMEOUT_MS = 20_000
        private const val MAX_HEADER_BYTES = 256 * 1024
        private const val MIN_IMAGE_RECOMPRESS_BYTES = 24 * 1024
        private const val MAX_BUFFER_BODY_BYTES = 512 * 1024
        private const val BLOCKED_TRACKER_ESTIMATED_BYTES = 16_384L
        private const val STREAM_BUFFER_BYTES = 32_768

        internal fun parseHostFromHeader(rawHost: String): String {
            val trimmed = rawHost.trim()
            if (trimmed.startsWith("[")) {
                val endBracket = trimmed.indexOf(']')
                return if (endBracket > 1) trimmed.substring(1, endBracket) else trimmed
            }
            return trimmed.substringBefore(':')
        }

        internal fun isWebSocketOrUpgradeRequest(headers: Map<String, String>): Boolean {
            val upgrade = headers.entries.firstOrNull { it.key.equals("Upgrade", ignoreCase = true) }?.value
            val connection = headers.entries.firstOrNull { it.key.equals("Connection", ignoreCase = true) }?.value
            return !upgrade.isNullOrBlank() ||
                (connection != null && connection.contains("upgrade", ignoreCase = true))
        }
    }
}
