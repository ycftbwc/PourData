package com.pourdata.app.data

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject

data class AppSettings(
    val deepOptimizationEnabled: Boolean = false,
    val dnsAdBlockerEnabled: Boolean = true,
    val blockDohDot: Boolean = false,
    val headerOptimizationEnabled: Boolean = true,
    val localCdnEnabled: Boolean = true,
    val localCdnAllowVersionFallback: Boolean = true,
    val webFontDropperEnabled: Boolean = true,
    val keepIconFonts: Boolean = true,
    val urlParamStripperEnabled: Boolean = true,
    val imageRecompressionEnabled: Boolean = false,
    val localResponseCacheEnabled: Boolean = true,
    val autoBypassCloudflare: Boolean = true,
    val autoBypassCertPinning: Boolean = true,
    val dropQuicInDeepMode: Boolean = true,
    val upstreamDns: String = "1.1.1.1",
    val caCertInstalledConfirmed: Boolean = false,
    val rootCaAutoInstallEnabled: Boolean = false
)

class SettingsRepository(context: Context) {

    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _settings = MutableStateFlow(loadFromPrefs())
    val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    fun update(transform: (AppSettings) -> AppSettings) {
        val updated = transform(_settings.value)
        _settings.value = updated
        saveToPrefs(updated)
    }

    fun exportToJson(): String {
        val current = _settings.value
        return JSONObject().apply {
            put(KEY_DEEP_OPTIMIZATION, current.deepOptimizationEnabled)
            put(KEY_DNS_AD_BLOCKER, current.dnsAdBlockerEnabled)
            put(KEY_BLOCK_DOH_DOT, current.blockDohDot)
            put(KEY_HEADER_OPTIMIZATION, current.headerOptimizationEnabled)
            put(KEY_LOCAL_CDN, current.localCdnEnabled)
            put(KEY_LOCAL_CDN_ALLOW_VERSION_FALLBACK, current.localCdnAllowVersionFallback)
            put(KEY_WEB_FONT_DROPPER, current.webFontDropperEnabled)
            put(KEY_KEEP_ICON_FONTS, current.keepIconFonts)
            put(KEY_URL_PARAM_STRIPPER, current.urlParamStripperEnabled)
            put(KEY_IMAGE_RECOMPRESSION, current.imageRecompressionEnabled)
            put(KEY_LOCAL_RESPONSE_CACHE, current.localResponseCacheEnabled)
            put(KEY_AUTO_BYPASS_CLOUDFLARE, current.autoBypassCloudflare)
            put(KEY_AUTO_BYPASS_CERT_PINNING, current.autoBypassCertPinning)
            put(KEY_DROP_QUIC_IN_DEEP_MODE, current.dropQuicInDeepMode)
            put(KEY_UPSTREAM_DNS, current.upstreamDns)
            put(KEY_CA_CERT_CONFIRMED, current.caCertInstalledConfirmed)
            put(KEY_ROOT_CA_AUTO_INSTALL, current.rootCaAutoInstallEnabled)
        }.toString(2)
    }

    fun importFromJson(json: String): Boolean {
        return try {
            val obj = JSONObject(json)
            val current = _settings.value
            val imported = AppSettings(
                deepOptimizationEnabled = obj.optBoolean(KEY_DEEP_OPTIMIZATION, current.deepOptimizationEnabled),
                dnsAdBlockerEnabled = obj.optBoolean(KEY_DNS_AD_BLOCKER, current.dnsAdBlockerEnabled),
                blockDohDot = obj.optBoolean(KEY_BLOCK_DOH_DOT, current.blockDohDot),
                headerOptimizationEnabled = obj.optBoolean(KEY_HEADER_OPTIMIZATION, current.headerOptimizationEnabled),
                localCdnEnabled = obj.optBoolean(KEY_LOCAL_CDN, current.localCdnEnabled),
                localCdnAllowVersionFallback = obj.optBoolean(KEY_LOCAL_CDN_ALLOW_VERSION_FALLBACK, current.localCdnAllowVersionFallback),
                webFontDropperEnabled = obj.optBoolean(KEY_WEB_FONT_DROPPER, current.webFontDropperEnabled),
                keepIconFonts = obj.optBoolean(KEY_KEEP_ICON_FONTS, current.keepIconFonts),
                urlParamStripperEnabled = obj.optBoolean(KEY_URL_PARAM_STRIPPER, current.urlParamStripperEnabled),
                imageRecompressionEnabled = obj.optBoolean(KEY_IMAGE_RECOMPRESSION, current.imageRecompressionEnabled),
                localResponseCacheEnabled = obj.optBoolean(KEY_LOCAL_RESPONSE_CACHE, current.localResponseCacheEnabled),
                autoBypassCloudflare = obj.optBoolean(KEY_AUTO_BYPASS_CLOUDFLARE, current.autoBypassCloudflare),
                autoBypassCertPinning = obj.optBoolean(KEY_AUTO_BYPASS_CERT_PINNING, current.autoBypassCertPinning),
                dropQuicInDeepMode = obj.optBoolean(KEY_DROP_QUIC_IN_DEEP_MODE, current.dropQuicInDeepMode),
                upstreamDns = obj.optString(KEY_UPSTREAM_DNS, current.upstreamDns).ifBlank { "1.1.1.1" },
                caCertInstalledConfirmed = obj.optBoolean(KEY_CA_CERT_CONFIRMED, current.caCertInstalledConfirmed),
                rootCaAutoInstallEnabled = obj.optBoolean(KEY_ROOT_CA_AUTO_INSTALL, current.rootCaAutoInstallEnabled)
            )
            _settings.value = imported
            saveToPrefs(imported)
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun loadFromPrefs(): AppSettings {
        val defaults = AppSettings()
        val prefsVersion = prefs.getInt(KEY_PREFS_VERSION, 1)
        val allowFallback = if (prefsVersion < CURRENT_PREFS_VERSION) {
            prefs.edit()
                .putBoolean(KEY_LOCAL_CDN_ALLOW_VERSION_FALLBACK, true)
                .putInt(KEY_PREFS_VERSION, CURRENT_PREFS_VERSION)
                .apply()
            true
        } else {
            prefs.getBoolean(KEY_LOCAL_CDN_ALLOW_VERSION_FALLBACK, defaults.localCdnAllowVersionFallback)
        }
        return AppSettings(
            deepOptimizationEnabled = prefs.getBoolean(KEY_DEEP_OPTIMIZATION, defaults.deepOptimizationEnabled),
            dnsAdBlockerEnabled = prefs.getBoolean(KEY_DNS_AD_BLOCKER, defaults.dnsAdBlockerEnabled),
            blockDohDot = prefs.getBoolean(KEY_BLOCK_DOH_DOT, defaults.blockDohDot),
            headerOptimizationEnabled = prefs.getBoolean(KEY_HEADER_OPTIMIZATION, defaults.headerOptimizationEnabled),
            localCdnEnabled = prefs.getBoolean(KEY_LOCAL_CDN, defaults.localCdnEnabled),
            localCdnAllowVersionFallback = allowFallback,
            webFontDropperEnabled = prefs.getBoolean(KEY_WEB_FONT_DROPPER, defaults.webFontDropperEnabled),
            keepIconFonts = prefs.getBoolean(KEY_KEEP_ICON_FONTS, defaults.keepIconFonts),
            urlParamStripperEnabled = prefs.getBoolean(KEY_URL_PARAM_STRIPPER, defaults.urlParamStripperEnabled),
            imageRecompressionEnabled = prefs.getBoolean(KEY_IMAGE_RECOMPRESSION, defaults.imageRecompressionEnabled),
            localResponseCacheEnabled = prefs.getBoolean(KEY_LOCAL_RESPONSE_CACHE, defaults.localResponseCacheEnabled),
            autoBypassCloudflare = prefs.getBoolean(KEY_AUTO_BYPASS_CLOUDFLARE, defaults.autoBypassCloudflare),
            autoBypassCertPinning = prefs.getBoolean(KEY_AUTO_BYPASS_CERT_PINNING, defaults.autoBypassCertPinning),
            dropQuicInDeepMode = prefs.getBoolean(KEY_DROP_QUIC_IN_DEEP_MODE, defaults.dropQuicInDeepMode),
            upstreamDns = prefs.getString(KEY_UPSTREAM_DNS, defaults.upstreamDns) ?: defaults.upstreamDns,
            caCertInstalledConfirmed = prefs.getBoolean(KEY_CA_CERT_CONFIRMED, defaults.caCertInstalledConfirmed),
            rootCaAutoInstallEnabled = prefs.getBoolean(KEY_ROOT_CA_AUTO_INSTALL, defaults.rootCaAutoInstallEnabled)
        )
    }

    private fun saveToPrefs(s: AppSettings) {
        prefs.edit()
            .putBoolean(KEY_DEEP_OPTIMIZATION, s.deepOptimizationEnabled)
            .putBoolean(KEY_DNS_AD_BLOCKER, s.dnsAdBlockerEnabled)
            .putBoolean(KEY_BLOCK_DOH_DOT, s.blockDohDot)
            .putBoolean(KEY_HEADER_OPTIMIZATION, s.headerOptimizationEnabled)
            .putBoolean(KEY_LOCAL_CDN, s.localCdnEnabled)
            .putBoolean(KEY_LOCAL_CDN_ALLOW_VERSION_FALLBACK, s.localCdnAllowVersionFallback)
            .putBoolean(KEY_WEB_FONT_DROPPER, s.webFontDropperEnabled)
            .putBoolean(KEY_KEEP_ICON_FONTS, s.keepIconFonts)
            .putBoolean(KEY_URL_PARAM_STRIPPER, s.urlParamStripperEnabled)
            .putBoolean(KEY_IMAGE_RECOMPRESSION, s.imageRecompressionEnabled)
            .putBoolean(KEY_LOCAL_RESPONSE_CACHE, s.localResponseCacheEnabled)
            .putBoolean(KEY_AUTO_BYPASS_CLOUDFLARE, s.autoBypassCloudflare)
            .putBoolean(KEY_AUTO_BYPASS_CERT_PINNING, s.autoBypassCertPinning)
            .putBoolean(KEY_DROP_QUIC_IN_DEEP_MODE, s.dropQuicInDeepMode)
            .putString(KEY_UPSTREAM_DNS, s.upstreamDns)
            .putBoolean(KEY_CA_CERT_CONFIRMED, s.caCertInstalledConfirmed)
            .putBoolean(KEY_ROOT_CA_AUTO_INSTALL, s.rootCaAutoInstallEnabled)
            .apply()
    }

    companion object {
        private const val PREFS_NAME = "pourdata_settings"
        private const val KEY_PREFS_VERSION = "prefs_version"
        private const val CURRENT_PREFS_VERSION = 2
        private const val KEY_DEEP_OPTIMIZATION = "deep_optimization_enabled"
        private const val KEY_DNS_AD_BLOCKER = "dns_ad_blocker_enabled"
        private const val KEY_BLOCK_DOH_DOT = "block_doh_dot"
        private const val KEY_HEADER_OPTIMIZATION = "header_optimization_enabled"
        private const val KEY_LOCAL_CDN = "local_cdn_enabled"
        private const val KEY_LOCAL_CDN_ALLOW_VERSION_FALLBACK = "local_cdn_allow_version_fallback"
        private const val KEY_WEB_FONT_DROPPER = "web_font_dropper_enabled"
        private const val KEY_KEEP_ICON_FONTS = "keep_icon_fonts"
        private const val KEY_URL_PARAM_STRIPPER = "url_param_stripper_enabled"
        private const val KEY_IMAGE_RECOMPRESSION = "image_recompression_enabled"
        private const val KEY_LOCAL_RESPONSE_CACHE = "local_response_cache_enabled"
        private const val KEY_AUTO_BYPASS_CLOUDFLARE = "auto_bypass_cloudflare"
        private const val KEY_AUTO_BYPASS_CERT_PINNING = "auto_bypass_cert_pinning"
        private const val KEY_DROP_QUIC_IN_DEEP_MODE = "drop_quic_in_deep_mode"
        private const val KEY_UPSTREAM_DNS = "upstream_dns"
        private const val KEY_CA_CERT_CONFIRMED = "ca_cert_installed_confirmed"
        private const val KEY_ROOT_CA_AUTO_INSTALL = "root_ca_auto_install_enabled"
    }
}
