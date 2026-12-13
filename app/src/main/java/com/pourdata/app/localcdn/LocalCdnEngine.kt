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
    private val assetProvider: AssetProvider,
    private val allowVersionFallback: () -> Boolean = { false }
) {
    private data class CdnRule(
        val libraryName: String,
        val assetPath: String,
        val contentType: String,
        val estimatedBytesSaved: Long,
        val pathRegex: Regex
    )

    private data class MappingsData(
        val hosts: Map<String, Map<String, Map<String, String>>>,
        val versions: Map<String, List<String>>,
        val files: Set<String>,
        val totalMappings: Int
    )

    private val mappings: MappingsData? by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        val raw = assetProvider.openAsset(MAPPINGS_ASSET_PATH) ?: return@lazy null
        try {
            parseMappingsJson(raw.decodeToString())
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        private const val MAPPINGS_ASSET_PATH = "localcdn/mappings.json"
        private const val VERSION_PLACEHOLDER = "{version}"
        private const val DEFAULT_ESTIMATED_BYTES_SAVED = 64_000L

        private val VERSION_RE = Regex("""(?:\d{1,2}\.){1,3}\d{1,2}(?:-\d)?|latest""")
        private val SINGLE_NUMBER_RE = Regex("""[@/v](\d{1,2})([/.]|$)""")

        private const val JS_CONTENT_TYPE = "application/javascript;charset=UTF-8"
        private const val CSS_CONTENT_TYPE = "text/css;charset=UTF-8"

        private val LEGACY_SUPPORTED_HOSTS = setOf(
            "cdnjs.cloudflare.com",
            "cdn.jsdelivr.net",
            "ajax.googleapis.com",
            "code.jquery.com",
            "unpkg.com",
            "stackpath.bootstrapcdn.com",
            "maxcdn.bootstrapcdn.com"
        )

        private val LEGACY_RULES = listOf(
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
                pathRegex = Regex(""".*/(font-?awesome.*/all\.min\.css|font-?awesome[^/]*\.min\.css)$""", RegexOption.IGNORE_CASE)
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

    fun mappingCount(): Int = mappings?.totalMappings ?: LEGACY_RULES.size

    fun supportedHostCount(): Int = mappings?.hosts?.size ?: LEGACY_SUPPORTED_HOSTS.size

    fun cdnHosts(): Set<String> = mappings?.hosts?.keys ?: LEGACY_SUPPORTED_HOSTS

    fun isKnownCdnHost(host: String): Boolean {
        val normalized = host.lowercase()
        val mapped = mappings?.hosts
        return if (mapped != null) normalized in mapped else normalized in LEGACY_SUPPORTED_HOSTS
    }

    fun match(host: String, path: String): LocalCdnMatch? {
        val normalizedHost = host.trim().lowercase()
        val data = mappings
        if (data != null) {
            return matchFromMappings(data, normalizedHost, path)
        }
        return matchLegacy(normalizedHost, path)
    }

    fun serve(host: String, path: String): LocalCdnResponse? {
        val match = match(host, path) ?: return null
        val body = assetProvider.openAsset(match.assetPath) ?: return null

        val headers = linkedMapOf(
            "Content-Type" to match.contentType,
            "Cache-Control" to "no-cache",
            "Access-Control-Allow-Origin" to "*",
            "Access-Control-Allow-Methods" to "GET, HEAD, OPTIONS",
            "Access-Control-Allow-Headers" to "*",
            "X-LocalCDN" to "1",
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

    private fun matchLegacy(normalizedHost: String, path: String): LocalCdnMatch? {
        if (normalizedHost !in LEGACY_SUPPORTED_HOSTS) {
            return null
        }
        val cleanPath = path.substringBefore('?').substringBefore('#')
        val rule = LEGACY_RULES.firstOrNull { it.pathRegex.matches(cleanPath) } ?: return null

        return LocalCdnMatch(
            libraryName = rule.libraryName,
            assetPath = rule.assetPath,
            contentType = rule.contentType,
            estimatedBytesSaved = rule.estimatedBytesSaved
        )
    }

    private fun matchFromMappings(
        data: MappingsData,
        normalizedHost: String,
        path: String
    ): LocalCdnMatch? {
        val hostMappings = data.hosts[normalizedHost] ?: return null
        val cleanPath = path.substringBefore('?').substringBefore('#')

        var bestBasePath = ""
        var bestPatternMap: Map<String, String>? = null
        val hasQuery = path.contains('?')

        for ((bp, pm) in hostMappings) {
            if (cleanPath.startsWith(bp) || (hasQuery && path.startsWith(bp))) {
                if (bp.length > bestBasePath.length) {
                    bestBasePath = bp
                    bestPatternMap = pm
                }
            }
        }
        if (normalizedHost == "fonts.googleapis.com" || normalizedHost == "fonts.gstatic.com") {
            val cleanRel = cleanPath.trimStart('/')
            if (cleanRel.isNotEmpty() && !cleanRel.contains("..")) {
                val materialCandidate = "google-material-design-icons/$cleanRel"
                if (materialCandidate in data.files) {
                    return LocalCdnMatch(
                        libraryName = "google-material-design-icons",
                        assetPath = "localcdn/resources/$materialCandidate",
                        contentType = contentTypeForPath(materialCandidate),
                        estimatedBytesSaved = DEFAULT_ESTIMATED_BYTES_SAVED
                    )
                }
            }
        }
        if (normalizedHost == "use.fontawesome.com" ||
            cleanPath.contains("font-awesome", ignoreCase = true) ||
            cleanPath.contains("fontawesome", ignoreCase = true)
        ) {
            matchFontAwesomeWebfont(cleanPath, data)?.let { return it }
        }
        val patternMap = bestPatternMap ?: return null

        if (hasQuery && bestBasePath.isNotEmpty()) {
            val querySub = path.substring(bestBasePath.length)
            for ((mold, rel) in patternMap) {
                if (querySub.startsWith(mold)) {
                    val resolvedQuery = resolveLocalFile(rel, data.files)
                    if (resolvedQuery != null) {
                        val libName = resolvedQuery.substringBefore('/')
                        return LocalCdnMatch(
                            libraryName = libName,
                            assetPath = "localcdn/resources/$resolvedQuery",
                            contentType = contentTypeForPath(resolvedQuery),
                            estimatedBytesSaved = DEFAULT_ESTIMATED_BYTES_SAVED
                        )
                    }
                }
            }
        }

        val resourcePath = cleanPath.substring(bestBasePath.length)

        var requestedVersion = ""
        val pattern: String
        val verMatch = VERSION_RE.find(resourcePath)
        if (verMatch != null) {
            requestedVersion = verMatch.value
            pattern = resourcePath.substring(0, verMatch.range.first) +
                VERSION_PLACEHOLDER +
                resourcePath.substring(verMatch.range.last + 1)
        } else {
            val singleMatch = SINGLE_NUMBER_RE.find(resourcePath)
            if (singleMatch != null) {
                val group1 = singleMatch.groups[1]!!
                requestedVersion = group1.value
                pattern = resourcePath.substring(0, group1.range.first) +
                    VERSION_PLACEHOLDER +
                    resourcePath.substring(group1.range.last + 1)
            } else {
                pattern = resourcePath
            }
        }

        var bestMold = ""
        var relResourceTemplate = ""
        for ((mold, rel) in patternMap) {
            if (pattern.startsWith(mold) && mold.length > bestMold.length) {
                bestMold = mold
                relResourceTemplate = rel
            }
        }
        if (relResourceTemplate.isEmpty()) {
            return null
        }

        // Directory prefix mappings (e.g. "tinymce/{version}/" -> "tinymce/{version}/")
        // append the remaining subpath from resourcePath after bestMold.
        if (relResourceTemplate.endsWith("/")) {
            val rawPrefixLen = if (bestMold.contains(VERSION_PLACEHOLDER)) {
                bestMold.replace(VERSION_PLACEHOLDER, requestedVersion).length
            } else {
                bestMold.length
            }
            val rawSuffix = if (rawPrefixLen <= resourcePath.length) {
                resourcePath.substring(rawPrefixLen).trimStart('/')
            } else {
                ""
            }
            if (rawSuffix.isEmpty() || rawSuffix.contains("..")) return null
            relResourceTemplate = "$relResourceTemplate$rawSuffix"
        }

        val hasVerPlaceholder = relResourceTemplate.contains(VERSION_PLACEHOLDER)
        val lib = relResourceTemplate.substringBefore('/')
        val resolved = if (hasVerPlaceholder) {
            val targetVersion = if (allowVersionFallback() || requestedVersion == "latest") {
                bestVersion(lib, requestedVersion, data.versions)
            } else {
                if (requestedVersion.isEmpty()) return null
                requestedVersion
            }
            val primaryRel = relResourceTemplate.replace(VERSION_PLACEHOLDER, targetVersion)
            resolveLocalFile(primaryRel, data.files) ?: run {
                if (!allowVersionFallback()) null
                else {
                    data.versions[lib].orEmpty().firstNotNullOfOrNull { altVer ->
                        if (altVer == targetVersion) null
                        else resolveLocalFile(relResourceTemplate.replace(VERSION_PLACEHOLDER, altVer), data.files)
                    }
                }
            }
        } else {
            resolveLocalFile(relResourceTemplate, data.files)
        } ?: return null

        val libraryName = resolved.substringBefore('/')
        return LocalCdnMatch(
            libraryName = libraryName,
            assetPath = "localcdn/resources/$resolved",
            contentType = contentTypeForPath(resolved),
            estimatedBytesSaved = DEFAULT_ESTIMATED_BYTES_SAVED
        )
    }

    private fun matchFontAwesomeWebfont(cleanPath: String, data: MappingsData): LocalCdnMatch? {
        val markers = listOf("/webfonts/", "/fonts/", "/font/")
        var matchedMarker: String? = null
        var idx = -1
        for (m in markers) {
            val pos = cleanPath.indexOf(m, ignoreCase = true)
            if (pos >= 0) {
                matchedMarker = m
                idx = pos
                break
            }
        }
        if (matchedMarker == null || idx < 0) return null
        val fileName = cleanPath.substring(idx + matchedMarker.length)
        if (fileName.isEmpty() || fileName.contains('/') || fileName.contains("..")) return null
        val subDir = matchedMarker.trim('/')
        val verMatch = VERSION_RE.find(cleanPath)
        val requestedVer = verMatch?.value ?: ""
        val targetVer = if (allowVersionFallback() || requestedVer == "latest") {
            bestVersion("font-awesome", requestedVer, data.versions)
        } else {
            if (requestedVer.isEmpty()) return null
            requestedVer
        }
        val candidateVers = if (allowVersionFallback()) {
            (listOf(targetVer) + data.versions["font-awesome"].orEmpty()).distinct()
        } else {
            listOf(targetVer)
        }
        for (ver in candidateVers) {
            for (dir in listOf(subDir, "webfonts", "fonts", "font").distinct()) {
                val candidate = "font-awesome/$ver/$dir/$fileName"
                if (candidate in data.files) {
                    return LocalCdnMatch(
                        libraryName = "font-awesome",
                        assetPath = "localcdn/resources/$candidate",
                        contentType = contentTypeForPath(candidate),
                        estimatedBytesSaved = DEFAULT_ESTIMATED_BYTES_SAVED
                    )
                }
            }
        }
        return null
    }

    private fun resolveLocalFile(relPath: String, files: Set<String>): String? {
        val candidates = ArrayList<String>(5)
        candidates.add(relPath)
        candidates.add("${relPath}m")
        if (relPath.endsWith(".jsm")) {
            candidates.add(relPath.dropLast(1))
        }
        if (relPath.endsWith(".js")) {
            val base = relPath.dropLast(3)
            candidates.add("$base.min.jsm")
            candidates.add("$base.min.js")
        }
        if (relPath.endsWith(".css")) {
            val base = relPath.dropLast(4)
            candidates.add("$base.min.css")
        }
        for (cand in candidates) {
            if (cand in files) {
                return cand
            }
        }
        return null
    }

    private fun bestVersion(
        lib: String,
        requested: String,
        versions: Map<String, List<String>>
    ): String {
        val list = versions[lib]
        if (list.isNullOrEmpty()) {
            return requested
        }
        val req = parseVersion(requested) ?: return list[0]

        for (v in list) {
            val parsed = parseVersion(v) ?: continue
            if (compareVersions(parsed, req) == 0) {
                return v
            }
        }
        for (v in list) {
            val parsed = parseVersion(v) ?: continue
            if (parsed.isNotEmpty() && req.isNotEmpty() && parsed[0] == req[0]) {
                return v
            }
        }
        return list[0]
    }

    private fun parseVersion(s: String): List<Int>? {
        val trimmed = s.removePrefix("v")
        val parts = trimmed.split('.')
        val result = ArrayList<Int>(parts.size)
        for (p in parts) {
            val digits = p.takeWhile { it in '0'..'9' }
            if (digits.isEmpty()) continue
            val n = digits.toIntOrNull() ?: return null
            result.add(n)
        }
        return if (result.isEmpty()) null else result
    }

    private fun compareVersions(a: List<Int>, b: List<Int>): Int {
        val len = minOf(a.size, b.size)
        for (i in 0 until len) {
            if (a[i] != b[i]) {
                return if (a[i] > b[i]) 1 else -1
            }
        }
        return when {
            a.size > b.size -> 1
            a.size < b.size -> -1
            else -> 0
        }
    }

    private fun contentTypeForPath(path: String): String {
        val ext = path.substringAfterLast('.', "").lowercase()
        return when (ext) {
            "js", "jsm", "mjs" -> JS_CONTENT_TYPE
            "css" -> CSS_CONTENT_TYPE
            "woff2" -> "font/woff2"
            "woff" -> "font/woff"
            "ttf" -> "font/ttf"
            "eot" -> "application/vnd.ms-fontobject"
            "svg" -> "image/svg+xml"
            "png" -> "image/png"
            "jpg", "jpeg" -> "image/jpeg"
            "gif" -> "image/gif"
            "webp" -> "image/webp"
            "json", "map" -> "application/json"
            "html", "htm" -> "text/html;charset=UTF-8"
            else -> "application/octet-stream"
        }
    }

    private fun parseMappingsJson(json: String): MappingsData {
        val root = JsonReader(json).readObject()
        val hostsObj = root["hosts"] as? Map<*, *> ?: emptyMap<String, Any?>()
        val versionsObj = root["versions"] as? Map<*, *> ?: emptyMap<String, Any?>()
        val filesList = root["files"] as? List<*> ?: emptyList<Any?>()

        val hosts = HashMap<String, Map<String, Map<String, String>>>(hostsObj.size)
        var totalMappings = 0
        for ((hostKey, baseObj) in hostsObj) {
            val host = hostKey as? String ?: continue
            val baseMapRaw = baseObj as? Map<*, *> ?: continue
            val baseMap = HashMap<String, Map<String, String>>(baseMapRaw.size)
            for ((bpKey, pmObj) in baseMapRaw) {
                val bp = bpKey as? String ?: continue
                val pmRaw = pmObj as? Map<*, *> ?: continue
                val pm = HashMap<String, String>(pmRaw.size)
                for ((patKey, resVal) in pmRaw) {
                    val pat = patKey as? String ?: continue
                    val res = resVal as? String ?: continue
                    pm[pat] = res
                    totalMappings++
                }
                baseMap[bp] = pm
            }
            hosts[host.lowercase()] = baseMap
        }

        val versions = HashMap<String, List<String>>(versionsObj.size)
        for ((libKey, verListRaw) in versionsObj) {
            val lib = libKey as? String ?: continue
            val list = (verListRaw as? List<*>)?.mapNotNull { it as? String } ?: continue
            versions[lib] = list
        }

        val files = HashSet<String>(filesList.size)
        for (f in filesList) {
            if (f is String) files.add(f)
        }

        return MappingsData(hosts, versions, files, totalMappings)
    }

    private class JsonReader(private val src: String) {
        private var pos = 0

        fun readObject(): Map<String, Any?> {
            skipWhitespace()
            expect('{')
            val map = LinkedHashMap<String, Any?>()
            skipWhitespace()
            if (peek() == '}') {
                pos++
                return map
            }
            while (true) {
                skipWhitespace()
                val key = readString()
                skipWhitespace()
                expect(':')
                val value = readValue()
                map[key] = value
                skipWhitespace()
                when (peek()) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return map
                    }
                    else -> throw IllegalArgumentException("Expected ',' or '}' at $pos")
                }
            }
        }

        private fun readArray(): List<Any?> {
            expect('[')
            val list = ArrayList<Any?>()
            skipWhitespace()
            if (peek() == ']') {
                pos++
                return list
            }
            while (true) {
                list.add(readValue())
                skipWhitespace()
                when (peek()) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return list
                    }
                    else -> throw IllegalArgumentException("Expected ',' or ']' at $pos")
                }
            }
        }

        private fun readValue(): Any? {
            skipWhitespace()
            return when (peek()) {
                '{' -> readObject()
                '[' -> readArray()
                '"' -> readString()
                't' -> {
                    pos += 4
                    true
                }
                'f' -> {
                    pos += 5
                    false
                }
                'n' -> {
                    pos += 4
                    null
                }
                else -> readNumber()
            }
        }

        private fun readString(): String {
            expect('"')
            val sb = StringBuilder()
            while (pos < src.length) {
                val c = src[pos++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        val esc = src[pos++]
                        when (esc) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                val hex = src.substring(pos, pos + 4)
                                sb.append(hex.toInt(16).toChar())
                                pos += 4
                            }
                            else -> sb.append(esc)
                        }
                    }
                    else -> sb.append(c)
                }
            }
            throw IllegalArgumentException("Unterminated string")
        }

        private fun readNumber(): Number {
            val start = pos
            while (pos < src.length && src[pos] in "-0123456789.eE+") {
                pos++
            }
            val s = src.substring(start, pos)
            return if (s.contains('.') || s.contains('e') || s.contains('E')) s.toDouble() else s.toLong()
        }

        private fun skipWhitespace() {
            while (pos < src.length && src[pos] in " \t\r\n") {
                pos++
            }
        }

        private fun peek(): Char = src[pos]

        private fun expect(c: Char) {
            if (src[pos] != c) {
                throw IllegalArgumentException("Expected '$c' at $pos, got '${src[pos]}'")
            }
            pos++
        }
    }
}
