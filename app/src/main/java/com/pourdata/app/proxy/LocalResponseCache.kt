package com.pourdata.app.proxy

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.security.MessageDigest

data class CachedHttpResponse(
    val statusLine: String,
    val headers: Map<String, String>,
    val body: ByteArray,
    val expiresAtMs: Long
)

class LocalResponseCache(
    private val cacheDir: File,
    private val maxBytes: Long = 25L * 1024L * 1024L
) {
    private val lock = Any()
    private val memoryCache = object : LinkedHashMap<String, CachedHttpResponse>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CachedHttpResponse>?): Boolean {
            return size > MAX_MEMORY_ENTRIES
        }
    }
    private var currentDiskBytes: Long = 0L
    private val _sizeBytesFlow = MutableStateFlow(0L)
    val sizeBytesFlow: StateFlow<Long> = _sizeBytesFlow.asStateFlow()

    init {
        cacheDir.mkdirs()
        currentDiskBytes = cacheDir.listFiles()?.sumOf { it.length() } ?: 0L
        _sizeBytesFlow.value = currentDiskBytes
    }

    fun get(urlKey: String): CachedHttpResponse? {
        val now = System.currentTimeMillis()
        synchronized(lock) {
            val mem = memoryCache[urlKey]
            if (mem != null) {
                if (mem.expiresAtMs > now) {
                    return mem
                } else {
                    memoryCache.remove(urlKey)
                    deleteDiskFile(urlKey)
                    return null
                }
            }

            val file = fileForKey(urlKey)
            if (!file.exists()) return null

            val loaded = readFromDisk(file)
            if (loaded == null || loaded.expiresAtMs <= now) {
                deleteDiskFile(urlKey)
                return null
            }

            memoryCache[urlKey] = loaded
            return loaded
        }
    }

    fun put(
        urlKey: String,
        statusLine: String,
        headers: Map<String, String>,
        body: ByteArray
    ) {
        if (body.isEmpty() || body.size > MAX_SINGLE_ENTRY_BYTES) return

        val cacheControl = headers.entries
            .firstOrNull { it.key.equals("Cache-Control", ignoreCase = true) }
            ?.value
            ?.lowercase()
            .orEmpty()

        if (cacheControl.contains("no-store") || cacheControl.contains("private")) {
            return
        }

        val maxAgeSec = parseMaxAgeSeconds(cacheControl) ?: DEFAULT_TTL_SECONDS
        if (maxAgeSec <= 0L) return

        val expiresAtMs = System.currentTimeMillis() + maxAgeSec * 1000L
        val entry = CachedHttpResponse(
            statusLine = statusLine,
            headers = headers,
            body = body,
            expiresAtMs = expiresAtMs
        )

        synchronized(lock) {
            memoryCache[urlKey] = entry
            writeToDisk(urlKey, entry)
            evictIfNeeded()
        }
    }

    fun clear() {
        synchronized(lock) {
            memoryCache.clear()
            cacheDir.listFiles()?.forEach { it.delete() }
            currentDiskBytes = 0L
            _sizeBytesFlow.value = 0L
        }
    }

    fun sizeBytes(): Long {
        synchronized(lock) {
            return currentDiskBytes
        }
    }

    private fun parseMaxAgeSeconds(cacheControl: String): Long? {
        val parts = cacheControl.split(',')
        for (part in parts) {
            val trimmed = part.trim()
            if (trimmed.startsWith("max-age=")) {
                return trimmed.removePrefix("max-age=").trim().toLongOrNull()
            }
        }
        return null
    }

    private fun fileForKey(urlKey: String): File {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(urlKey.toByteArray(Charsets.UTF_8))
        val hex = digest.joinToString("") { "%02x".format(it) }
        return File(cacheDir, "$hex.cache")
    }

    private fun deleteDiskFile(urlKey: String) {
        val f = fileForKey(urlKey)
        if (f.exists()) {
            val len = f.length()
            if (f.delete()) {
                currentDiskBytes = maxOf(0L, currentDiskBytes - len)
                _sizeBytesFlow.value = currentDiskBytes
            }
        }
    }

    private fun writeToDisk(urlKey: String, entry: CachedHttpResponse) {
        val file = fileForKey(urlKey)
        val oldLen = if (file.exists()) file.length() else 0L

        val baos = ByteArrayOutputStream()
        DataOutputStream(baos).use { out ->
            out.writeUTF(entry.statusLine)
            out.writeLong(entry.expiresAtMs)
            out.writeInt(entry.headers.size)
            for ((k, v) in entry.headers) {
                out.writeUTF(k)
                out.writeUTF(v)
            }
            out.writeInt(entry.body.size)
            out.write(entry.body)
        }
        val bytes = baos.toByteArray()
        file.writeBytes(bytes)
        currentDiskBytes = maxOf(0L, currentDiskBytes - oldLen) + bytes.size.toLong()
        _sizeBytesFlow.value = currentDiskBytes
    }

    private fun readFromDisk(file: File): CachedHttpResponse? {
        return try {
            val bytes = file.readBytes()
            DataInputStream(ByteArrayInputStream(bytes)).use { inp ->
                val statusLine = inp.readUTF()
                val expiresAtMs = inp.readLong()
                val headerCount = inp.readInt()
                val headers = LinkedHashMap<String, String>(headerCount)
                repeat(headerCount) {
                    val k = inp.readUTF()
                    val v = inp.readUTF()
                    headers[k] = v
                }
                val bodyLen = inp.readInt()
                if (bodyLen < 0 || bodyLen > MAX_SINGLE_ENTRY_BYTES) return null
                val body = ByteArray(bodyLen)
                inp.readFully(body)
                CachedHttpResponse(statusLine, headers, body, expiresAtMs)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun evictIfNeeded() {
        if (currentDiskBytes <= maxBytes) return
        val files = cacheDir.listFiles()?.sortedBy { it.lastModified() } ?: return
        for (f in files) {
            if (currentDiskBytes <= maxBytes) break
            val len = f.length()
            if (f.delete()) {
                currentDiskBytes = maxOf(0L, currentDiskBytes - len)
            }
        }
        _sizeBytesFlow.value = currentDiskBytes
    }

    companion object {
        private const val MAX_MEMORY_ENTRIES = 64
        private const val MAX_SINGLE_ENTRY_BYTES = 2 * 1024 * 1024
        private const val DEFAULT_TTL_SECONDS = 300L
    }
}
