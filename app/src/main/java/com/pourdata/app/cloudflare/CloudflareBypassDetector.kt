package com.pourdata.app.cloudflare

import java.util.Collections

/**
 * Detects Cloudflare challenges, cookies, and mitigated responses so that
 * affected hosts can bypass MITM/inspection and preserve compatibility.
 *
 * Pure Kotlin/JVM compatible and thread-safe.
 */
class CloudflareBypassDetector(
    private val maxCacheSize: Int = 512,
    private val onHostDetected: ((host: String, reason: String) -> Unit)? = null
) {

    companion object {
        val CLOUDFLARE_COOKIES: Set<String> = setOf(
            "__cf_bm",
            "cf_clearance",
            "__cflb",
            "__cfruid",
            "_cfuvid",
            "__cfwaitingroom",
            "cf_ob_info",
            "cf_use_ob"
        )

        const val CLOUDFLARE_CHALLENGE_COOKIE_PREFIX = "cf_chl_"

        val ALWAYS_BYPASS_HOSTS: Set<String> = setOf(
            "challenges.cloudflare.com",
            "dash.cloudflare.com",
            "www.cloudflare.com"
        )

        const val ALWAYS_BYPASS_PATH_PREFIX = "/cdn-cgi/"

        /**
         * Hosts that must NEVER be added to host-only bypasses (e.g., so LocalCDN
         * continues working for cdnjs.cloudflare.com).
         */
        val EXCLUDED_HOSTS: Set<String> = setOf(
            "cloudflare.com",
            "cdnjs.cloudflare.com"
        )

        private val CHALLENGE_STATUS_CODES: Set<Int> = setOf(403, 429, 503)
    }

    private val cacheLock = Any()

    private val lruCache: MutableMap<String, Boolean> =
        Collections.synchronizedMap(
            object : LinkedHashMap<String, Boolean>(
                maxCacheSize.coerceAtLeast(1),
                0.75f,
                true
            ) {
                override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Boolean>?): Boolean {
                    return size > maxCacheSize.coerceAtLeast(1)
                }
            }
        )

    private fun normalizeHost(host: String): String {
        return host.trim().lowercase().substringBefore(':')
    }

    private fun isCloudflareCookieName(name: String): Boolean {
        return name in CLOUDFLARE_COOKIES || name.startsWith(CLOUDFLARE_CHALLENGE_COOKIE_PREFIX)
    }

    fun hasCloudflareCookie(cookieHeader: String?): Boolean {
        if (cookieHeader.isNullOrBlank()) return false
        val parts = cookieHeader.split(';')
        for (part in parts) {
            val name = part.substringBefore('=').trim()
            if (name.isNotEmpty() && isCloudflareCookieName(name)) {
                return true
            }
        }
        return false
    }

    fun shouldBypassRequest(host: String, path: String, headers: Map<String, String>): Boolean {
        val normalizedHost = normalizeHost(host)
        if (normalizedHost in ALWAYS_BYPASS_HOSTS) {
            return true
        }
        if (path.startsWith(ALWAYS_BYPASS_PATH_PREFIX)) {
            return true
        }
        val cookieHeader = headers.entries.firstOrNull { it.key.equals("cookie", ignoreCase = true) }?.value
        if (hasCloudflareCookie(cookieHeader)) {
            return true
        }
        if (normalizedHost.isNotEmpty() && normalizedHost !in EXCLUDED_HOSTS && isCachedBypassHost(normalizedHost)) {
            return true
        }
        return false
    }

    fun inspectResponse(
        host: String,
        statusCode: Int,
        responseHeaders: Map<String, List<String>>
    ): Boolean {
        val normalizedHost = normalizeHost(host)
        var detectedReason: String? = null

        val cfMitigated = getHeaderValues(responseHeaders, "cf-mitigated")
        if (cfMitigated.any { it.trim().equals("challenge", ignoreCase = true) }) {
            detectedReason = "cf-mitigated: challenge"
        }

        if (detectedReason == null && statusCode in CHALLENGE_STATUS_CODES) {
            val serverValues = getHeaderValues(responseHeaders, "server")
            val hasCloudflareServer = serverValues.any { it.contains("cloudflare", ignoreCase = true) }
            val cfRayValues = getHeaderValues(responseHeaders, "cf-ray")
            val hasCfRay = cfRayValues.any { it.isNotBlank() }
            if (hasCloudflareServer || hasCfRay) {
                detectedReason = "HTTP $statusCode with Cloudflare headers"
            }
        }

        if (detectedReason == null) {
            val setCookies = getHeaderValues(responseHeaders, "set-cookie")
            for (setCookie in setCookies) {
                val cookieName = setCookie.substringBefore(';').substringBefore('=').trim()
                if (cookieName.isNotEmpty() && isCloudflareCookieName(cookieName)) {
                    detectedReason = "Set-Cookie: $cookieName"
                    break
                }
            }
        }

        if (detectedReason != null) {
            if (normalizedHost.isNotEmpty() && normalizedHost !in EXCLUDED_HOSTS) {
                synchronized(cacheLock) {
                    lruCache[normalizedHost] = true
                }
                onHostDetected?.invoke(normalizedHost, detectedReason)
            }
            return true
        }

        return false
    }

    fun isCachedBypassHost(host: String): Boolean {
        val normalizedHost = normalizeHost(host)
        if (normalizedHost.isEmpty() || normalizedHost in EXCLUDED_HOSTS) {
            return false
        }
        synchronized(cacheLock) {
            return lruCache.containsKey(normalizedHost)
        }
    }

    fun preloadBypassHosts(hosts: Collection<String>) {
        synchronized(cacheLock) {
            for (host in hosts) {
                val normalizedHost = normalizeHost(host)
                if (normalizedHost.isNotEmpty() && normalizedHost !in EXCLUDED_HOSTS) {
                    lruCache[normalizedHost] = true
                }
            }
        }
    }

    fun getCachedHosts(): Set<String> {
        synchronized(cacheLock) {
            return lruCache.keys.toSet()
        }
    }

    fun clearCache() {
        synchronized(cacheLock) {
            lruCache.clear()
        }
    }

    private fun getHeaderValues(headers: Map<String, List<String>>, name: String): List<String> {
        for ((key, values) in headers) {
            if (key.equals(name, ignoreCase = true)) {
                return values
            }
        }
        return emptyList()
    }
}
