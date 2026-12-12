package com.pourdata.app.localcdn

import android.content.res.AssetManager

fun interface AssetProvider {
    fun openAsset(assetPath: String): ByteArray?
}

class AndroidAssetProvider(
    private val assetManager: AssetManager
) : AssetProvider {
    override fun openAsset(assetPath: String): ByteArray? {
        return try {
            assetManager.open(assetPath).use { it.readBytes() }
        } catch (_: Exception) {
            null
        }
    }
}

data class LocalCdnMatch(
    val libraryName: String,
    val assetPath: String,
    val contentType: String,
    val estimatedBytesSaved: Long
)

data class LocalCdnResponse(
    val statusCode: Int,
    val contentType: String,
    val headers: Map<String, String>,
    val body: ByteArray,
    val libraryName: String
)

class LocalCdnEngine(
    private val assetProvider: AssetProvider
) {
    private data class CdnRule(
        val libraryName: String,
        val assetPath: String,
        val contentType: String,
        val estimatedBytesSaved: Long,
        val pathRegex: Regex
    )

    companion object {
        private val SUPPORTED_HOSTS = setOf(
            "cdnjs.cloudflare.com",
            "cdn.jsdelivr.net",
            "ajax.googleapis.com",
            "code.jquery.com",
            "unpkg.com",
            "stackpath.bootstrapcdn.com",
            "maxcdn.bootstrapcdn.com"
        )

        private const val JS_CONTENT_TYPE = "application/javascript; charset=utf-8"
        private const val CSS_CONTENT_TYPE = "text/css; charset=utf-8"

        private val RULES = listOf(
            CdnRule(
                libraryName = "jQuery",
                assetPath = "localcdn/jquery-3.7.1.min.js",
                contentType = JS_CONTENT_TYPE,
                estimatedBytesSaved = 88_000L,
                pathRegex = Regex(""".*/(jquery[^/]*\.min\.js|jquery-[^/]*\.js)$""", RegexOption.IGNORE_CASE)
            ),
            CdnRule(
                libraryName = "Bootstrap CSS",
                assetPath = "localcdn/bootstrap-5.3.3.min.css",
                contentType = CSS_CONTENT_TYPE,
                estimatedBytesSaved = 230_000L,
                pathRegex = Regex(""".*/bootstrap[^/]*\.min\.css$""", RegexOption.IGNORE_CASE)
            ),
            CdnRule(
                libraryName = "Bootstrap JS",
                assetPath = "localcdn/bootstrap-5.3.3.bundle.min.js",
                contentType = JS_CONTENT_TYPE,
                estimatedBytesSaved = 80_000L,
                pathRegex = Regex(""".*/bootstrap[^/]*\.min\.js$""", RegexOption.IGNORE_CASE)
            ),
            CdnRule(
                libraryName = "Lodash",
                assetPath = "localcdn/lodash-4.17.21.min.js",
                contentType = JS_CONTENT_TYPE,
                estimatedBytesSaved = 72_000L,
                pathRegex = Regex(""".*/lodash[^/]*\.min\.js$""", RegexOption.IGNORE_CASE)
            ),
            CdnRule(
                libraryName = "Vue",
                assetPath = "localcdn/vue-3.5.12.global.prod.js",
                contentType = JS_CONTENT_TYPE,
                estimatedBytesSaved = 130_000L,
                pathRegex = Regex(""".*/(vue[^/]*\.global\.prod\.js|vue[^/]*\.min\.js)$""", RegexOption.IGNORE_CASE)
            ),
            CdnRule(
                libraryName = "React",
                assetPath = "localcdn/react-18.3.1.production.min.js",
                contentType = JS_CONTENT_TYPE,
                estimatedBytesSaved = 11_000L,
                pathRegex = Regex(""".*/react[^/]*\.production\.min\.js$""", RegexOption.IGNORE_CASE)
            ),
            CdnRule(
                libraryName = "Font Awesome CSS",
                assetPath = "localcdn/fontawesome-6.5.2.min.css",
                contentType = CSS_CONTENT_TYPE,
                estimatedBytesSaved = 100_000L,
                pathRegex = Regex(""".*/(fontawesome[^/]*/all\.min\.css|font-awesome[^/]*\.min\.css)$""", RegexOption.IGNORE_CASE)
            ),
            CdnRule(
                libraryName = "Axios",
                assetPath = "localcdn/axios-1.7.7.min.js",
                contentType = JS_CONTENT_TYPE,
                estimatedBytesSaved = 45_000L,
                pathRegex = Regex(""".*/axios[^/]*\.min\.js$""", RegexOption.IGNORE_CASE)
            )
        )
    }

    fun match(host: String, path: String): LocalCdnMatch? {
        val normalizedHost = host.trim().lowercase()
        if (normalizedHost !in SUPPORTED_HOSTS) {
            return null
        }

        val cleanPath = path.substringBefore('?').substringBefore('#')
        val rule = RULES.firstOrNull { it.pathRegex.matches(cleanPath) } ?: return null

        return LocalCdnMatch(
            libraryName = rule.libraryName,
            assetPath = rule.assetPath,
            contentType = rule.contentType,
            estimatedBytesSaved = rule.estimatedBytesSaved
        )
    }

    fun serve(host: String, path: String): LocalCdnResponse? {
        val match = match(host, path) ?: return null
        val body = assetProvider.openAsset(match.assetPath) ?: return null

        val headers = linkedMapOf(
            "Content-Type" to match.contentType,
            "Access-Control-Allow-Origin" to "*",
            "Cache-Control" to "public, max-age=31536000, immutable",
            "X-PourData-LocalCDN" to match.libraryName,
            "Content-Length" to body.size.toString()
        )

        return LocalCdnResponse(
            statusCode = 200,
            contentType = match.contentType,
            headers = headers,
            body = body,
            libraryName = match.libraryName
        )
    }
}
