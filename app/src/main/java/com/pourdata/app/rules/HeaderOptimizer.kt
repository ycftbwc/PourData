package com.pourdata.app.rules

class HeaderOptimizer {
    companion object {
        private val IMAGE_EXTENSIONS = listOf(".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".avif")
        private const val MODERN_IMAGE_ACCEPT = "image/avif,image/webp,*/*;q=0.8"
    }

    fun optimizeRequestHeaders(
        headers: Map<String, String>,
        path: String,
        enableSaveData: Boolean = true,
        enableModernImageAccept: Boolean = true
    ): Map<String, String> {
        val result = linkedMapOf<String, String>()
        var existingAcceptValue: String? = null

        for ((key, value) in headers) {
            if (key.equals("save-data", ignoreCase = true) && enableSaveData) {
                continue
            }
            if (key.equals("accept", ignoreCase = true)) {
                existingAcceptValue = value
                if (enableModernImageAccept && isImageRequest(path, value)) {
                    continue
                }
            }
            result[key] = value
        }

        if (enableSaveData) {
            result["Save-Data"] = "on"
        }

        if (enableModernImageAccept && isImageRequest(path, existingAcceptValue)) {
            result["Accept"] = MODERN_IMAGE_ACCEPT
        }

        return result
    }

    private fun isImageRequest(path: String, acceptHeader: String?): Boolean {
        val cleanPath = path.lowercase().substringBefore('#').substringBefore('?')
        if (IMAGE_EXTENSIONS.any { cleanPath.endsWith(it) }) {
            return true
        }
        if (acceptHeader != null && acceptHeader.trim().lowercase().startsWith("image/")) {
            return true
        }
        return false
    }
}
