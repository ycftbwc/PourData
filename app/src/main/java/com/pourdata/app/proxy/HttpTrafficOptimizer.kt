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
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class HttpTrafficOptimizer(
    private val settingsRepository: SettingsRepository,
    private val statsRepository: StatsRepository,
    private val cloudflareDetector: CloudflareBypassDetector,
    private val certPinningManager: CertPinningBypassManager,
    private val localCdnEngine: LocalCdnEngine,
    private val webFontFilter: WebFontFilter,
    private val headerOptimizer: HeaderOptimizer,
    private val localResponseCache: LocalResponseCache,
    private val protectSocket: (Socket) -> Boolean = { true }
) {

    companion object {
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val READ_TIMEOUT_MS = 30_000
        private const val BUFFER_SIZE = 16_384
        private const val IMAGE_RECOMPRESS_THRESHOLD_BYTES = 25 * 1024
        private const val ESTIMATED_FONT_BYTES_SAVED = 45L * 1024L
        private const val LOCAL_CDN_LATENCY_SAVED_MS = 120L
        private const val CACHE_LATENCY_SAVED_MS = 80L
    }

    private data class HttpRequest(
        val method: String,
        val path: String,
        val version: String,
        val headers: LinkedHashMap<String, String>,
        val body: ByteArray
    )

    private data class HttpResponseHead(
        val statusLine: String,
        val statusCode: Int,
        val headers: LinkedHashMap<String, String>,
        val multiHeaders: Map<String, List<String>>
    )

    fun handleHttpStream(
        clientIn: InputStream,
        clientOut: OutputStream,
        targetHost: String,
        targetPort: Int,
        isHttps: Boolean,
        appPackage: String
    ) {
        val bufferedIn = BufferedInputStream(clientIn, BUFFER_SIZE)

        while (true) {
            val request = readHttpRequest(bufferedIn) ?: break
            val settings = settingsRepository.settings.value
            val hostHeader = request.headers.entries
                .firstOrNull { it.key.equals("Host", ignoreCase = true) }
                ?.value
                ?.substringBefore(':')
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
            val effectiveHost = hostHeader ?: targetHost
            val isGet = request.method.equals("GET", ignoreCase = true)

            // a) Cloudflare bypass check
            if (settings.autoBypassCloudflare &&
                cloudflareDetector.shouldBypassRequest(effectiveHost, request.path, request.headers)
            ) {
                statsRepository.recordEvent(
                    appPackage = appPackage,
                    host = effectiveHost,
                    path = request.path,
                    action = "BYPASSED",
                    reason = "Cloudflare bypass"
                )
                forwardUnmodified(
                    request = request,
                    clientOut = clientOut,
                    targetHost = targetHost,
                    targetPort = targetPort,
                    isHttps = isHttps
                )
                if (shouldCloseConnection(request.headers, null)) break
                continue
            }

            // b) URL tracking param stripping
            var cleanedPath = request.path
            if (isGet && settings.urlParamStripperEnabled) {
                val stripResult = UrlTrackingParamStripper.stripTrackingParams(request.path)
                if (stripResult.strippedCount > 0) {
                    cleanedPath = stripResult.cleanedUrl
                    statsRepository.recordEvent(
                        appPackage = appPackage,
                        host = effectiveHost,
                        path = cleanedPath,
                        action = "OPTIMIZED",
                        reason = "Stripped ${stripResult.strippedCount} tracking params",
                        paramsDelta = stripResult.strippedCount.toLong()
                    )
                }
            }

            // c) LocalCDN check
            if (isGet && settings.localCdnEnabled) {
                val cdnResponse = localCdnEngine.serve(effectiveHost, cleanedPath)
                if (cdnResponse != null) {
                    val statusLine = "HTTP/1.1 200 OK"
                    writeHttpResponse(clientOut, statusLine, cdnResponse.headers, cdnResponse.body)
                    statsRepository.recordEvent(
                        appPackage = appPackage,
                        host = effectiveHost,
                        path = cleanedPath,
                        action = "LOCAL_CDN",
                        reason = "LocalCDN: ${cdnResponse.libraryName}",
                        bytesSaved = cdnResponse.body.size.toLong(),
                        latencySavedMs = LOCAL_CDN_LATENCY_SAVED_MS,
                        localCdnDelta = 1L
                    )
                    if (shouldCloseConnection(request.headers, cdnResponse.headers)) break
                    continue
                }
            }

            // d) Local response cache check
            val scheme = if (isHttps) "https" else "http"
            val fullUrl = "$scheme://$effectiveHost$cleanedPath"
            if (isGet && settings.localResponseCacheEnabled) {
                val cached = localResponseCache.get(fullUrl)
                if (cached != null) {
                    writeHttpResponse(clientOut, cached.statusLine, cached.headers, cached.body)
                    statsRepository.recordEvent(
                        appPackage = appPackage,
                        host = effectiveHost,
                        path = cleanedPath,
                        action = "CACHED",
                        reason = "LocalResponseCache hit",
                        bytesSaved = cached.body.size.toLong(),
                        latencySavedMs = CACHE_LATENCY_SAVED_MS,
                        cacheDelta = 1L
                    )
                    if (shouldCloseConnection(request.headers, cached.headers)) break
                    continue
                }
            }

            // e) Web font dropper
            if (isGet && settings.webFontDropperEnabled) {
                val acceptHeader = request.headers.entries
                    .firstOrNull { it.key.equals("Accept", ignoreCase = true) }
                    ?.value
                val fontDecision = webFontFilter.evaluate(
                    url = fullUrl,
                    acceptHeader = acceptHeader,
                    contentType = null,
                    keepIconFonts = settings.keepIconFonts
                )
                if (fontDecision.shouldDrop) {
                    val emptyHeaders = linkedMapOf(
                        "Content-Type" to "text/plain; charset=utf-8",
                        "Content-Length" to "0",
                        "X-PourData-Blocked" to "WebFont"
                    )
                    writeHttpResponse(clientOut, "HTTP/1.1 200 OK", emptyHeaders, ByteArray(0))
                    statsRepository.recordEvent(
                        appPackage = appPackage,
                        host = effectiveHost,
                        path = cleanedPath,
                        action = "BLOCKED",
                        reason = fontDecision.reason,
                        bytesSaved = ESTIMATED_FONT_BYTES_SAVED,
                        fontsDelta = 1L
                    )
                    if (shouldCloseConnection(request.headers, emptyHeaders)) break
                    continue
                }
            }

            // f) Optimize request headers
            val optimizedHeaders = if (settings.headerOptimizationEnabled) {
                headerOptimizer.optimizeRequestHeaders(
                    headers = request.headers,
                    path = cleanedPath,
                    enableSaveData = true,
                    enableModernImageAccept = true
                )
            } else {
                request.headers
            }

            // g) Connect upstream & send request
            val upstreamSocket = connectUpstream(targetHost, targetPort, isHttps)
            try {
                val upstreamOut = upstreamSocket.getOutputStream()
                val upstreamIn = BufferedInputStream(upstreamSocket.getInputStream(), BUFFER_SIZE)

                writeHttpRequest(
                    out = upstreamOut,
                    method = request.method,
                    path = cleanedPath,
                    version = request.version,
                    headers = optimizedHeaders,
                    body = request.body
                )

                val respHead = readHttpResponseHead(upstreamIn) ?: break

                // h) Inspect response for Cloudflare
                if (settings.autoBypassCloudflare &&
                    cloudflareDetector.inspectResponse(effectiveHost, respHead.statusCode, respHead.multiHeaders)
                ) {
                    statsRepository.recordEvent(
                        appPackage = appPackage,
                        host = effectiveHost,
                        path = cleanedPath,
                        action = "BYPASSED",
                        reason = "Cloudflare response detected"
                    )
                }

                // i) Streaming media check
                val contentType = respHead.headers.entries
                    .firstOrNull { it.key.equals("Content-Type", ignoreCase = true) }
                    ?.value
                val rangeHeader = request.headers.entries
                    .firstOrNull { it.key.equals("Range", ignoreCase = true) }
                    ?.value
                val isStreaming = certPinningManager.isStreamingMedia(contentType, rangeHeader)

                if (isStreaming) {
                    writeHttpResponseHead(clientOut, respHead.statusLine, respHead.headers)
                    streamResponseBody(upstreamIn, clientOut, respHead.headers)
                    clientOut.flush()
                } else {
                    val rawBody = readResponseBody(upstreamIn, respHead.headers)
                    var finalBody = rawBody
                    val finalHeaders = LinkedHashMap(respHead.headers)

                    // j) Image recompression
                    if (settings.imageRecompressionEnabled &&
                        rawBody.size > IMAGE_RECOMPRESS_THRESHOLD_BYTES &&
                        isRecompressibleImage(contentType)
                    ) {
                        val recompressed = recompressImage(rawBody)
                        if (recompressed != null && recompressed.size < rawBody.size) {
                            val saved = (rawBody.size - recompressed.size).toLong()
                            finalBody = recompressed
                            updateHeaderCaseInsensitive(finalHeaders, "Content-Type", "image/jpeg")
                            updateHeaderCaseInsensitive(finalHeaders, "Content-Length", finalBody.size.toString())
                            removeHeaderCaseInsensitive(finalHeaders, "Transfer-Encoding")
                            statsRepository.recordEvent(
                                appPackage = appPackage,
                                host = effectiveHost,
                                path = cleanedPath,
                                action = "OPTIMIZED",
                                reason = "Image recompressed",
                                bytesSaved = saved
                            )
                        }
                    }

                    // k) Store in localResponseCache if cacheable GET
                    if (isGet && settings.localResponseCacheEnabled && respHead.statusCode == 200) {
                        localResponseCache.put(fullUrl, respHead.statusLine, finalHeaders, finalBody)
                    }

                    // l) Write response to clientOut
                    writeHttpResponse(clientOut, respHead.statusLine, finalHeaders, finalBody)
                }

                if (shouldCloseConnection(request.headers, respHead.headers)) break
            } finally {
                runCatching { upstreamSocket.close() }
            }
        }
    }

    private fun forwardUnmodified(
        request: HttpRequest,
        clientOut: OutputStream,
        targetHost: String,
        targetPort: Int,
        isHttps: Boolean
    ) {
        val upstreamSocket = connectUpstream(targetHost, targetPort, isHttps)
        try {
            val upstreamOut = upstreamSocket.getOutputStream()
            val upstreamIn = BufferedInputStream(upstreamSocket.getInputStream(), BUFFER_SIZE)
            writeHttpRequest(
                out = upstreamOut,
                method = request.method,
                path = request.path,
                version = request.version,
                headers = request.headers,
                body = request.body
            )
            val respHead = readHttpResponseHead(upstreamIn) ?: return
            writeHttpResponseHead(clientOut, respHead.statusLine, respHead.headers)
            streamResponseBody(upstreamIn, clientOut, respHead.headers)
            clientOut.flush()
        } finally {
            runCatching { upstreamSocket.close() }
        }
    }

    private fun connectUpstream(host: String, port: Int, isHttps: Boolean): Socket {
        val plainSocket = Socket()
        protectSocket(plainSocket)
        plainSocket.soTimeout = READ_TIMEOUT_MS
        plainSocket.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS)
        if (!isHttps) {
            return plainSocket
        }
        val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val sslSocket = sslFactory.createSocket(plainSocket, host, port, true) as SSLSocket
        sslSocket.soTimeout = READ_TIMEOUT_MS
        sslSocket.startHandshake()
        return sslSocket
    }

    private fun readHttpRequest(input: InputStream): HttpRequest? {
        val requestLine = readLineCrlf(input) ?: return null
        if (requestLine.isEmpty()) return null
        val parts = requestLine.split(" ", limit = 3)
        if (parts.size < 3) return null
        val method = parts[0]
        val path = parts[1]
        val version = parts[2]

        val headers = LinkedHashMap<String, String>()
        while (true) {
            val line = readLineCrlf(input) ?: break
            if (line.isEmpty()) break
            val colonIdx = line.indexOf(':')
            if (colonIdx > 0) {
                val name = line.substring(0, colonIdx).trim()
                val value = line.substring(colonIdx + 1).trim()
                headers[name] = value
            }
        }

        val contentLength = headers.entries
            .firstOrNull { it.key.equals("Content-Length", ignoreCase = true) }
            ?.value
            ?.toIntOrNull()
            ?: 0

        val body = if (contentLength > 0) {
            readExactBytes(input, contentLength)
        } else {
            ByteArray(0)
        }

        return HttpRequest(method, path, version, headers, body)
    }

    private fun readHttpResponseHead(input: InputStream): HttpResponseHead? {
        val statusLine = readLineCrlf(input) ?: return null
        if (statusLine.isEmpty()) return null
        val statusCode = statusLine.split(" ").getOrNull(1)?.toIntOrNull() ?: 200

        val headers = LinkedHashMap<String, String>()
        val multiHeaders = LinkedHashMap<String, MutableList<String>>()
        while (true) {
            val line = readLineCrlf(input) ?: break
            if (line.isEmpty()) break
            val colonIdx = line.indexOf(':')
            if (colonIdx > 0) {
                val name = line.substring(0, colonIdx).trim()
                val value = line.substring(colonIdx + 1).trim()
                headers[name] = value
                multiHeaders.getOrPut(name) { mutableListOf() }.add(value)
            }
        }

        return HttpResponseHead(statusLine, statusCode, headers, multiHeaders)
    }

    private fun writeHttpRequest(
        out: OutputStream,
        method: String,
        path: String,
        version: String,
        headers: Map<String, String>,
        body: ByteArray
    ) {
        val sb = StringBuilder()
        sb.append(method).append(' ').append(path).append(' ').append(version).append("\r\n")
        for ((k, v) in headers) {
            sb.append(k).append(": ").append(v).append("\r\n")
        }
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(StandardCharsets.ISO_8859_1))
        if (body.isNotEmpty()) {
            out.write(body)
        }
        out.flush()
    }

    private fun writeHttpResponseHead(
        out: OutputStream,
        statusLine: String,
        headers: Map<String, String>
    ) {
        val sb = StringBuilder()
        sb.append(statusLine).append("\r\n")
        for ((k, v) in headers) {
            sb.append(k).append(": ").append(v).append("\r\n")
        }
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(StandardCharsets.ISO_8859_1))
    }

    private fun writeHttpResponse(
        out: OutputStream,
        statusLine: String,
        headers: Map<String, String>,
        body: ByteArray
    ) {
        val outHeaders = LinkedHashMap(headers)
        removeHeaderCaseInsensitive(outHeaders, "Transfer-Encoding")
        updateHeaderCaseInsensitive(outHeaders, "Content-Length", body.size.toString())
        writeHttpResponseHead(out, statusLine, outHeaders)
        if (body.isNotEmpty()) {
            out.write(body)
        }
        out.flush()
    }

    private fun readResponseBody(input: InputStream, headers: Map<String, String>): ByteArray {
        val transferEncoding = headers.entries
            .firstOrNull { it.key.equals("Transfer-Encoding", ignoreCase = true) }
            ?.value
            ?.lowercase()
        if (transferEncoding != null && transferEncoding.contains("chunked")) {
            return readChunkedBody(input)
        }

        val contentLength = headers.entries
            .firstOrNull { it.key.equals("Content-Length", ignoreCase = true) }
            ?.value
            ?.toIntOrNull()
        if (contentLength != null) {
            return if (contentLength > 0) readExactBytes(input, contentLength) else ByteArray(0)
        }

        val buffer = ByteArrayOutputStream()
        val chunk = ByteArray(BUFFER_SIZE)
        while (true) {
            val read = input.read(chunk)
            if (read <= 0) break
            buffer.write(chunk, 0, read)
        }
        return buffer.toByteArray()
    }

    private fun streamResponseBody(
        input: InputStream,
        out: OutputStream,
        headers: Map<String, String>
    ) {
        val transferEncoding = headers.entries
            .firstOrNull { it.key.equals("Transfer-Encoding", ignoreCase = true) }
            ?.value
            ?.lowercase()
        if (transferEncoding != null && transferEncoding.contains("chunked")) {
            while (true) {
                val sizeLine = readLineCrlf(input) ?: break
                out.write((sizeLine + "\r\n").toByteArray(StandardCharsets.ISO_8859_1))
                val chunkSize = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: 0
                if (chunkSize == 0) {
                    while (true) {
                        val trailer = readLineCrlf(input) ?: break
                        out.write((trailer + "\r\n").toByteArray(StandardCharsets.ISO_8859_1))
                        if (trailer.isEmpty()) break
                    }
                    break
                }
                val data = readExactBytes(input, chunkSize)
                out.write(data)
                readLineCrlf(input)
                out.write("\r\n".toByteArray(StandardCharsets.ISO_8859_1))
                out.flush()
            }
            return
        }

        val contentLength = headers.entries
            .firstOrNull { it.key.equals("Content-Length", ignoreCase = true) }
            ?.value
            ?.toLongOrNull()

        val buffer = ByteArray(BUFFER_SIZE)
        if (contentLength != null) {
            var remaining = contentLength
            while (remaining > 0) {
                val toRead = minOf(remaining, buffer.size.toLong()).toInt()
                val read = input.read(buffer, 0, toRead)
                if (read <= 0) break
                out.write(buffer, 0, read)
                remaining -= read
            }
        } else {
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                out.write(buffer, 0, read)
            }
        }
        out.flush()
    }

    private fun readChunkedBody(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        while (true) {
            val sizeLine = readLineCrlf(input) ?: break
            val chunkSize = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: 0
            if (chunkSize == 0) {
                while (true) {
                    val trailer = readLineCrlf(input) ?: break
                    if (trailer.isEmpty()) break
                }
                break
            }
            val data = readExactBytes(input, chunkSize)
            out.write(data)
            readLineCrlf(input)
        }
        return out.toByteArray()
    }

    private fun readExactBytes(input: InputStream, count: Int): ByteArray {
        val result = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val read = input.read(result, offset, count - offset)
            if (read < 0) throw EOFException("Unexpected EOF while reading $count bytes")
            offset += read
        }
        return result
    }

    private fun readLineCrlf(input: InputStream): String? {
        val sb = StringBuilder()
        var prev = -1
        while (true) {
            val b = input.read()
            if (b == -1) {
                return if (sb.isEmpty()) null else sb.toString()
            }
            if (b == '\n'.code) {
                if (prev == '\r'.code && sb.isNotEmpty()) {
                    sb.deleteCharAt(sb.length - 1)
                }
                return sb.toString()
            }
            sb.append(b.toChar())
            prev = b
        }
    }

    private fun isRecompressibleImage(contentType: String?): Boolean {
        val mime = contentType?.substringBefore(';')?.trim()?.lowercase() ?: return false
        return mime == "image/jpeg" || mime == "image/jpg" || mime == "image/png"
    }

    private fun recompressImage(rawBytes: ByteArray): ByteArray? {
        return runCatching {
            val bitmap = BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size) ?: return null
            try {
                val out = ByteArrayOutputStream()
                val ok = bitmap.compress(Bitmap.CompressFormat.JPEG, 72, out)
                if (ok) out.toByteArray() else null
            } finally {
                bitmap.recycle()
            }
        }.getOrNull()
    }

    private fun shouldCloseConnection(
        reqHeaders: Map<String, String>,
        respHeaders: Map<String, String>?
    ): Boolean {
        val reqConn = reqHeaders.entries
            .firstOrNull { it.key.equals("Connection", ignoreCase = true) }
            ?.value
            ?.lowercase()
        if (reqConn == "close") return true
        val respConn = respHeaders?.entries
            ?.firstOrNull { it.key.equals("Connection", ignoreCase = true) }
            ?.value
            ?.lowercase()
        return respConn == "close"
    }

    private fun updateHeaderCaseInsensitive(
        headers: LinkedHashMap<String, String>,
        key: String,
        value: String
    ) {
        removeHeaderCaseInsensitive(headers, key)
        headers[key] = value
    }

    private fun removeHeaderCaseInsensitive(
        headers: LinkedHashMap<String, String>,
        key: String
    ) {
        val existingKey = headers.keys.firstOrNull { it.equals(key, ignoreCase = true) }
        if (existingKey != null) {
            headers.remove(existingKey)
        }
    }
}
