package com.pourdata.app.rules

data class FontDecision(
    val shouldDrop: Boolean,
    val reason: String
)

class WebFontFilter {
    companion object {
        private val FONT_EXTENSIONS = listOf(".woff2", ".woff", ".ttf", ".otf", ".eot")
        private val FONT_URL_HINTS = listOf("fonts.gstatic.com", "fonts.googleapis.com/css")
        private val ICON_FONT_HINTS = listOf(
            "fontawesome",
            "fa-solid",
            "fa-regular",
            "fa-brands",
            "materialicons",
            "material-icons",
            "materialsymbols",
            "material-symbols",
            "bootstrap-icons",
            "ionicons",
            "icomoon",
            "feather",
            "octicons",
            "remixicon",
            "lucide",
            "tabler-icons",
            "glyphicons",
            "dashicons"
        )
    }

    fun evaluate(
        url: String,
        acceptHeader: String? = null,
        contentType: String? = null,
        keepIconFonts: Boolean = true
    ): FontDecision {
        val lowerUrl = url.lowercase()
        val pathWithoutQueryOrFragment = lowerUrl.substringBefore('#').substringBefore('?')

        val matchedExtension = FONT_EXTENSIONS.firstOrNull { pathWithoutQueryOrFragment.endsWith(it) }
        val matchedUrlHint = FONT_URL_HINTS.firstOrNull { lowerUrl.contains(it) }
        val lowerContentType = contentType?.lowercase()?.substringBefore(';')?.trim()
        val isFontMime = lowerContentType != null && (
            lowerContentType.startsWith("font/") ||
                lowerContentType.startsWith("application/font-") ||
                lowerContentType == "application/vnd.ms-fontobject"
            )

        val isFont = matchedExtension != null || matchedUrlHint != null || isFontMime
        if (!isFont) {
            return FontDecision(shouldDrop = false, reason = "not_a_font")
        }

        if (keepIconFonts) {
            val matchedIcon = ICON_FONT_HINTS.firstOrNull { lowerUrl.contains(it) }
            if (matchedIcon != null) {
                return FontDecision(shouldDrop = false, reason = "icon_font_whitelisted:$matchedIcon")
            }
        }

        val reason = when {
            matchedExtension != null -> "font_extension:$matchedExtension"
            matchedUrlHint != null -> "font_url_hint:$matchedUrlHint"
            else -> "font_mime:$lowerContentType"
        }
        return FontDecision(shouldDrop = true, reason = reason)
    }
}
