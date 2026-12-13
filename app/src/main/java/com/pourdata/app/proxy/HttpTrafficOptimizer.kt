package com.pourdata.app.proxy

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import com.pourdata.app.cloudflare.CertPinningBypassManager
import com.pourdata.app.cloudflare.CloudflareBypassDetector
import com.pourdata.app.data.SettingsRepository
import com.pourdata.app.data.StatsRepository
import com.pourdata.app.localcdn.LocalCdnEngine
import com.pourdata.app.rules.HeaderOptimizer
import com.pourdata.app.rules.UrlTrackingParamStripper
import com.pourdata.app.rules.WebFontFilter
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import javax.net.ssl.SSLSocketFactory

class HttpTrafficOptimizer(
    private val cloudflareBypassDetector: CloudflareBypassDetector,
    private val certPinningBypassManager: CertPinningBypassManager,
    private val localCdnEngine: LocalCdnEngine,
    private val webFontFilter: WebFontFilter,
    private val responseCache: LocalResponseCache,
    private val settingsRepository: SettingsRepository,
    private val statsRepository: StatsRepository,
    private val protectSocket: (Socket) -> Boolean
) {

    private val headerOptimizer = HeaderOptimizer()

    fun handleHttpSession(
        clientIn: InputStream,
        clientOut: OutputStream,
        targetHost: String,
        targetPort: Int,
        isTls: Boolean,
        appPackage: String
    ) {
        val request = readHttpRequest(clientIn) ?: return
        val settings = settingsRepository.settings.value

        val hostHeader = request.headers.entries
            .firstOrNull { it.key.equals("Host", ignoreCase = true) }
            ?.value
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
                statsRepository.recordEvent(
                    appPackage = appPackage,
                    host = hostHeader,
                    path = path,
                    action = "PARAMS_STRIPPED",
                    reason = "Removed ${stripped.strippedCount} tracking params",
                    paramsDelta = stripped.strippedCount.toLong()
                )
            }
        }

        // 2. LocalCDN hit (0 upstream bytes)
        if (settings.localCdnEnabled && request.method.equals("GET", ignoreCase = true)) {
            val cdnResp = localCdnEngine.serve(hostHeader, path)
            if (cdnResp != null) {
                val headers = linkedMapOf(
                    "Content-Type" to cdnResp.contentType,
                    "Content-Length" to cdnResp.body.size.toString(),
                    "Access-Control-Allow-Origin" to "*",
                    "X-PourData-Source" to "local-cdn",
                    "Connection" to "close"
                )
                writeHttpResponse(clientOut, "HTTP/1.1 200 OK", headers, cdnResp.body)
                statsRepository.recordEvent(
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
                return
            }
        }

        // 3. WebFont dropper
        if (settings.webFontDropperEnabled && request.method.equals("GET", ignoreCase = true)) {
            val acceptHeader = request.headers.entries
                .firstOrNull { it.key.equals("Accept", ignoreCase = true) }
                ?.value
            val fontDecision = webFontFilter.evaluate(
                url = if (isTls) "https://$hostHeader$path" else "http://$hostHeader$path",
                acceptHeader = acceptHeader,
                keepIconFonts = settings.keepIconFonts
            )
            if (fontDecision.shouldDrop) {
                val headers = linkedMapOf(
                    "Content-Length" to "0",
                    "X-PourData-Action" to "font-dropped",
                    "Connection" to "close"
                )
                writeHttpResponse(clientOut, "HTTP/1.1 204 No Content", headers, ByteArray(0))
                statsRepository.recordEvent(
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
                return
            }
        }

        val cacheKey = "$scheme://$hostHeader$path"

        // 4. LocalResponseCache hit
        if (settings.localResponseCacheEnabled && request.method.equals("GET", ignoreCase = true)) {
            val cached = responseCache.get(cacheKey)
            if (cached != null) {
                val outHeaders = LinkedHashMap(cached.headers)
                outHeaders["Content-Length"] = cached.body.size.toString()
                outHeaders["X-PourData-Cache"] = "HIT"
                outHeaders["Connection"] = "close"
                outHeaders.remove("Transfer-Encoding")
                writeHttpResponse(clientOut, cached.statusLine, outHeaders, cached.body)
                statsRepository.recordEvent(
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
                return
            }
        }

        // 5. Cloudflare request-level check
        val isCloudflareRequestBypass = settings.autoBypassCloudflare &&
            cloudflareBypassDetector.shouldBypassRequest(hostHeader, path, request.headers)
        if (isCloudflareRequestBypass) {
            statsRepository.recordBypassHost(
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
        outboundHeaders["Connection"] = "close"
        outboundHeaders.remove("Accept-Encoding")

        // 7. Forward upstream
        val upstreamSocket = Socket()
        try {
            protectSocket(upstreamSocket)
            upstreamSocket.connect(InetSocketAddress(targetHost, targetPort), CONNECT_TIMEOUT_MS)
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

                val response = readHttpResponse(upIn) ?: return

                // Inspect for Cloudflare protection
                val multiHeaders = response.headers.mapValues { listOf(it.value) }
                if (settings.autoBypassCloudflare &&
                    cloudflareBypassDetector.inspectResponse(hostHeader, response.statusCode, multiHeaders)
                ) {
                    statsRepository.recordBypassHost(
                        type = "CLOUDFLARE",
                        host = hostHeader,
                        appPackage = appPackage,
                        reason = "Cloudflare response header/status ${response.statusCode}"
                    )
                }

                // Check streaming media bypass
                val contentType = response.headers.entries
                    .firstOrNull { it.key.equals("Content-Type", ignoreCase = true) }
                    ?.value
                val rangeHeader = request.headers.entries
                    .firstOrNull { it.key.equals("Range", ignoreCase = true) }
                    ?.value
                val isStreaming = certPinningBypassManager.isStreamingMedia(contentType, rangeHeader)

                var finalBody = response.body
                val finalHeaders = LinkedHashMap(response.headers)
                var imageRecompressed = false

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
                        finalHeaders["Content-Length"] = finalBody.size.toString()
                        finalHeaders["X-PourData-Image-Saved"] = saved.toString()
                        imageRecompressed = true
                        statsRepository.recordEvent(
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
                    response.statusCode == 200
                ) {
                    responseCache.put(cacheKey, response.statusLine, finalHeaders, finalBody)
                }

                finalHeaders["Content-Length"] = finalBody.size.toString()
                finalHeaders["Connection"] = "close"
                finalHeaders.remove("Transfer-Encoding")
                writeHttpResponse(clientOut, response.statusLine, finalHeaders, finalBody)

                if (isCloudflareRequestBypass) {
                    statsRepository.recordEvent(
                        appPackage = appPackage,
                        host = hostHeader,
                        path = path,
                        action = "BYPASSED",
                        reason = "Cloudflare request challenge/cookie",
                        requestsDelta = 1L
                    )
                } else if (!imageRecompressed) {
                    if (settings.headerOptimizationEnabled) {
                        statsRepository.recordEvent(
                            appPackage = appPackage,
                            host = hostHeader,
                            path = path,
                            action = "OPTIMIZED",
                            reason = "${request.method} ${response.statusCode} (Save-Data)",
                            requestsDelta = 1L,
                            headersDelta = 1L
                        )
                    } else {
                        statsRepository.recordEvent(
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
            // Upstream failed or client closed
        }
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

        val contentLength = headers.entries
            .firstOrNull { it.key.equals("Content-Length", ignoreCase = true) }
            ?.value?.toIntOrNull() ?: 0

        val body = if (contentLength > 0) readFixedBytes(input, contentLength) else ByteArray(0)
        return HttpRequest(parts[0], parts[1], parts[2], headers, body)
    }

    private fun readHttpResponse(input: InputStream): HttpResponse? {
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

        val isChunked = headers.entries
            .any { it.key.equals("Transfer-Encoding", ignoreCase = true) && it.value.contains("chunked", ignoreCase = true) }
        val contentLength = headers.entries
            .firstOrNull { it.key.equals("Content-Length", ignoreCase = true) }
            ?.value?.toIntOrNull()

        val body = when {
            isChunked -> readChunkedBody(input)
            contentLength != null && contentLength >= 0 -> readFixedBytes(input, contentLength)
            else -> input.readBytes()
        }
        return HttpResponse(statusLine, statusCode, headers, body)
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
                readLine(input)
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
