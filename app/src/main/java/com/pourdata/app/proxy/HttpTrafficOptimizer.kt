package com.pourdata.app.proxy

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import com.pourdata.app.cloudflare.CertPinningBypassManager
import com.pourdata.app.cloudflare.CloudflareBypassDetector
import com.pourdata.app.data.AppSettings
import com.pourdata.app.data.SettingsRepository
import com.pourdata.app.data.StatsRepository
import com.pourdata.app.localcdn.LocalCdnEngine
import com.pourdata.app.rules.HeaderOptimizer
import com.pourdata.app.rules.UrlTrackingParamStripper
import com.pourdata.app.rules.WebFontFilter
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import javax.net.ssl.SSLSocketFactory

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
    private val protectSocket: (Socket) -> Boolean
) {

    constructor(
        cloudflareBypassDetector: CloudflareBypassDetector,
        certPinningBypassManager: CertPinningBypassManager,
        localCdnEngine: LocalCdnEngine,
        webFontFilter: WebFontFilter,
        responseCache: LocalResponseCache,
        settingsRepository: SettingsRepository,
        statsRepository: StatsRepository,
        protectSocket: (Socket) -> Boolean
    ) : this(
        cloudflareBypassDetector = cloudflareBypassDetector,
        certPinningBypassManager = certPinningBypassManager,
        localCdnEngine = localCdnEngine,
        webFontFilter = webFontFilter,
        responseCache = responseCache,
        settingsProvider = { settingsRepository.settings.value },
        statsSink = object : TrafficStatsSink {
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
                statsRepository.recordEvent(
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
                statsRepository.recordBypassHost(type, host, appPackage, reason)
            }
        },
        protectSocket = protectSocket
    )

    private val headerOptimizer = HeaderOptimizer()

    fun handleHttpSession(
        clientIn: InputStream,
        clientOut: OutputStream,
        targetHost: String,
        targetPort: Int,
        isTls: Boolean,
        appPackage: String,
        upstreamIp: String = targetHost
    ): Int {
        var requestsProcessed = 0
        while (true) {
            val request = readHttpRequest(clientIn) ?: break
            requestsProcessed++
            val settings = settingsProvider()
            val clientWantsClose = getHeaderCI(request.headers, "Connection")
                ?.contains("close", ignoreCase = true) == true
            val clientConnectionHeader = if (clientWantsClose) "close" else "keep-alive"

            val hostHeader = getHeaderCI(request.headers, "Host")
                ?.substringBefore(':')
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?: targetHost

            var path = request.path
            val scheme = if (isTls) "https" else "http"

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

            // 2. LocalCDN hit (0 upstream bytes) for OPTIONS, GET, HEAD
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

            // 6. Optimize headers (preserving native User-Agent)
            val outboundHeaders = if (settings.headerOptimizationEnabled && !isCloudflareRequestBypass) {
                headerOptimizer.optimizeRequestHeaders(
                    headers = request.headers,
                    path = path,
                    enableSaveData = true,
                    enableModernImageAccept = true
                ).toMutableMap()
            } else {
                request.headers.toMutableMap()
            }
            setHeaderCI(outboundHeaders, "Connection", "close")
            val clientAcceptEncoding = getHeaderCI(request.headers, "Accept-Encoding")
            removeHeaderCI(outboundHeaders, "Accept-Encoding")
            if (clientAcceptEncoding != null && clientAcceptEncoding.contains("gzip", ignoreCase = true)) {
                setHeaderCI(outboundHeaders, "Accept-Encoding", "gzip")
            }
            if (settings.dropQuicInDeepMode) {
                removeHeaderCI(outboundHeaders, "Alt-Used")
            }

            // 7. Forward upstream
            val upstreamSocket = Socket()
            var shouldCloseAfterResponse = clientWantsClose
            var responseWritten = false
            try {
                if (!protectSocket(upstreamSocket)) {
                    try { upstreamSocket.close() } catch (_: Exception) {}
                    break
                }
                upstreamSocket.connect(
                    InetSocketAddress(upstreamIp.ifBlank { targetHost }, targetPort),
                    CONNECT_TIMEOUT_MS
                )
                upstreamSocket.soTimeout = READ_TIMEOUT_MS

                val finalSocket: Socket = if (isTls) {
                    val sslSocket = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                        .createSocket(upstreamSocket, hostHeader, targetPort, true) as javax.net.ssl.SSLSocket
                    sslSocket.startHandshake()
                    sslSocket
                } else {
                    upstreamSocket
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

                    val response = readHttpResponse(upIn, request.method)
                    if (response == null) {
                        shouldCloseAfterResponse = true
                        return@use
                    }

                    // Inspect for Cloudflare protection
                    val multiHeaders = response.headers.mapValues { listOf(it.value) }
                    if (settings.autoBypassCloudflare &&
                        cloudflareBypassDetector.inspectResponse(hostHeader, response.statusCode, multiHeaders)
                    ) {
                        statsSink.recordBypassHost(
                            type = "CLOUDFLARE",
                            host = hostHeader,
                            appPackage = appPackage,
                            reason = "Cloudflare response header/status ${response.statusCode}"
                        )
                    }

                    // Check streaming media bypass
                    val contentType = getHeaderCI(response.headers, "Content-Type")
                    val rangeHeader = getHeaderCI(request.headers, "Range")
                    val isStreaming = certPinningBypassManager.isStreamingMedia(contentType, rangeHeader)

                    var finalBody = response.body
                    val finalHeaders = LinkedHashMap(response.headers)
                    var imageRecompressed = false

                    // HTML SRI stripping when LocalCDN is enabled
                    if (settings.localCdnEnabled &&
                        !isCloudflareRequestBypass &&
                        response.statusCode == 200 &&
                        contentType != null &&
                        contentType.contains("text/html", ignoreCase = true) &&
                        finalBody.isNotEmpty()
                    ) {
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
                    if (settings.imageRecompressionEnabled &&
                        !isCloudflareRequestBypass &&
                        !isStreaming &&
                        response.statusCode == 200 &&
                        contentType != null &&
                        isRecompressibleImage(contentType) &&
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

                    if (settings.dropQuicInDeepMode) {
                        removeHeaderCI(finalHeaders, "Alt-Svc")
                    }

                    // Store in LocalResponseCache if cacheable
                    if (settings.localResponseCacheEnabled &&
                        !isCloudflareRequestBypass &&
                        !isStreaming &&
                        request.method.equals("GET", ignoreCase = true) &&
                        response.statusCode == 200
                    ) {
                        responseCache.put(cacheKey, response.statusLine, finalHeaders, finalBody)
                    }

                    removeHeaderCI(finalHeaders, "Transfer-Encoding")
                    if (!request.method.equals("HEAD", ignoreCase = true) &&
                        response.statusCode !in 100..199 &&
                        response.statusCode != 204 &&
                        response.statusCode != 304
                    ) {
                        setHeaderCI(finalHeaders, "Content-Length", finalBody.size.toString())
                    }
                    setHeaderCI(finalHeaders, "Connection", clientConnectionHeader)
                    writeHttpResponse(clientOut, response.statusLine, finalHeaders, finalBody)
                    responseWritten = true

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
                        if (settings.headerOptimizationEnabled) {
                            statsSink.recordEvent(
                                appPackage = appPackage,
                                host = hostHeader,
                                path = path,
                                action = "OPTIMIZED",
                                reason = "${request.method} ${response.statusCode} (Save-Data)",
                                requestsDelta = 1L,
                                headersDelta = 1L
                            )
                        } else {
                            statsSink.recordEvent(
                                appPackage = appPackage,
                                host = hostHeader,
                                path = path,
                                action = "PASSTHROUGH",
                                reason = "${request.method} ${response.statusCode}",
                                requestsDelta = 1L
                            )
                        }
                    }
                }
            } catch (_: Exception) {
                try { upstreamSocket.close() } catch (_: Exception) {}
                shouldCloseAfterResponse = true
            }
            if (!responseWritten && shouldCloseAfterResponse) {
                runCatching {
                    writeHttpResponse(
                        clientOut,
                        "HTTP/1.1 502 Bad Gateway",
                        linkedMapOf("Content-Length" to "0", "Connection" to "close"),
                        ByteArray(0)
                    )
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
        val body: ByteArray
    )

    private data class HttpResponse(
        val statusLine: String,
        val statusCode: Int,
        val headers: Map<String, String>,
        val body: ByteArray
    )

    private fun readHttpRequest(input: InputStream): HttpRequest? {
        val headerBlock = readHeaderBlock(input) ?: return null
        val lines = headerBlock.split("\r\n")
        if (lines.isEmpty()) return null
        val parts = lines[0].split(' ', limit = 3)
        if (parts.size < 3) return null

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

        val body = when {
            isChunked -> readChunkedBody(input)
            contentLength > 0 -> readFixedBytes(input, contentLength)
            else -> ByteArray(0)
        }
        return HttpRequest(parts[0], parts[1], parts[2], headers, body)
    }

    private fun readHttpResponse(input: InputStream, requestMethod: String): HttpResponse? {
        val headerBlock = readHeaderBlock(input) ?: return null
        val lines = headerBlock.split("\r\n")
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

        val isBodiless = requestMethod.equals("HEAD", ignoreCase = true) ||
            statusCode in 100..199 ||
            statusCode == 204 ||
            statusCode == 304

        if (isBodiless) {
            return HttpResponse(statusLine, statusCode, headers, ByteArray(0))
        }

        val isChunked = headers.entries
            .any { it.key.equals("Transfer-Encoding", ignoreCase = true) && it.value.contains("chunked", ignoreCase = true) }
        val contentLength = getHeaderCI(headers, "Content-Length")?.toIntOrNull()

        val body = when {
            isChunked -> readChunkedBody(input)
            contentLength != null && contentLength >= 0 -> readFixedBytes(input, contentLength)
            else -> input.readBytes()
        }
        return HttpResponse(statusLine, statusCode, headers, body)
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
        val attrRegex = Regex("\\s+(?:integrity|crossorigin)\\s*=\\s*(?:\"[^\"]*\"|'[^']*'|[^\\s>]+)", RegexOption.IGNORE_CASE)
        return tagRegex.replace(html) { match ->
            val tag = match.value
            val referencesCdn = cdnHosts.any { host -> tag.contains(host, ignoreCase = true) }
            if (referencesCdn) attrRegex.replace(tag, "") else tag
        }
    }

    private fun readHeaderBlock(input: InputStream): String? {
        val baos = ByteArrayOutputStream()
        var prev3 = 0
        var prev2 = 0
        var prev1 = 0
        while (true) {
            val b = input.read()
            if (b == -1) return null
            baos.write(b)
            if (prev3 == '\r'.code && prev2 == '\n'.code && prev1 == '\r'.code && b == '\n'.code) {
                break
            }
            prev3 = prev2
            prev2 = prev1
            prev1 = b
            if (baos.size() > MAX_HEADER_BYTES) return null
        }
        return baos.toString(StandardCharsets.ISO_8859_1.name()).trimEnd('\r', '\n')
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

    private fun writeHttpResponse(
        out: OutputStream,
        statusLine: String,
        headers: Map<String, String>,
        body: ByteArray
    ) {
        val headerText = buildString {
            append(statusLine).append("\r\n")
            for ((k, v) in headers) {
                append(k).append(": ").append(v).append("\r\n")
            }
            append("\r\n")
        }
        out.write(headerText.toByteArray(StandardCharsets.ISO_8859_1))
        if (body.isNotEmpty()) {
            out.write(body)
        }
        out.flush()
    }

    companion object {
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val READ_TIMEOUT_MS = 20_000
        private const val MAX_HEADER_BYTES = 64 * 1024
        private const val MIN_IMAGE_RECOMPRESS_BYTES = 24 * 1024
    }
}
