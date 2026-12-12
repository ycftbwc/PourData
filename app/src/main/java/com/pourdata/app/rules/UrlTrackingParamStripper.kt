package com.pourdata.app.rules

data class StripResult(
    val cleanedUrl: String,
    val strippedCount: Int,
    val strippedParams: List<String>
)

object UrlTrackingParamStripper {
    private val TRACKING_PARAMS = setOf(
        "fbclid",
        "gclid",
        "dclid",
        "gbraid",
        "wbraid",
        "msclkid",
        "mc_eid",
        "mc_cid",
        "igshid",
        "twclid",
        "si",
        "yclid",
        "oly_anon_id",
        "oly_enc_id",
        "_hsenc",
        "_hsmi",
        "mkt_tok",
        "vero_id",
        "ref_src",
        "ref_url",
        "s_cid",
        "spm",
        "_openstat",
        "irclickid"
    )

    fun stripTrackingParams(url: String): StripResult {
        if (url.isEmpty()) {
            return StripResult(url, 0, emptyList())
        }

        val fragmentIndex = url.indexOf('#')
        val urlWithoutFragment = if (fragmentIndex >= 0) url.substring(0, fragmentIndex) else url
        val fragment = if (fragmentIndex >= 0) url.substring(fragmentIndex) else ""

        val queryIndex = urlWithoutFragment.indexOf('?')
        if (queryIndex < 0) {
            return StripResult(url, 0, emptyList())
        }

        val base = urlWithoutFragment.substring(0, queryIndex)
        val query = urlWithoutFragment.substring(queryIndex + 1)
        if (query.isEmpty()) {
            return StripResult(url, 0, emptyList())
        }

        val keptParams = mutableListOf<String>()
        val strippedParams = mutableListOf<String>()

        for (part in query.split('&')) {
            if (part.isEmpty()) {
                continue
            }
            val eqIndex = part.indexOf('=')
            val key = if (eqIndex >= 0) part.substring(0, eqIndex) else part
            val lowerKey = key.lowercase()

            if (lowerKey.startsWith("utm_") || TRACKING_PARAMS.contains(lowerKey)) {
                strippedParams.add(key)
            } else {
                keptParams.add(part)
            }
        }

        if (strippedParams.isEmpty()) {
            return StripResult(url, 0, emptyList())
        }

        val cleanedUrl = buildString {
            append(base)
            if (keptParams.isNotEmpty()) {
                append('?')
                append(keptParams.joinToString("&"))
            }
            append(fragment)
        }

        return StripResult(
            cleanedUrl = cleanedUrl,
            strippedCount = strippedParams.size,
            strippedParams = strippedParams
        )
    }
}
