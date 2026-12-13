package com.pourdata.app.cloudflare

import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

data class PinBypassKey(val appPackage: String, val sniHostname: String)

class CertPinningBypassManager(
    private val onPinDetected: ((appPackage: String, sniHostname: String, reason: String) -> Unit)? = null
) {
    private val detectedPins: MutableSet<PinBypassKey> = ConcurrentHashMap.newKeySet()

    fun isPinningTlsAlert(alertDescription: Int): Boolean {
        return alertDescription == ALERT_HANDSHAKE_FAILURE ||
            alertDescription == ALERT_BAD_CERTIFICATE ||
            alertDescription == ALERT_CERTIFICATE_UNKNOWN ||
            alertDescription == ALERT_UNKNOWN_CA
    }

    fun isAutoPinRecordingAllowed(appPackage: String, caTrustConfirmed: Boolean): Boolean {
        if (!caTrustConfirmed) return false
        val normalizedPkg = appPackage.trim().lowercase(Locale.ROOT)
        if (normalizedPkg.isEmpty() || normalizedPkg == "unknown" || normalizedPkg == "*") {
            return false
        }
        return !BROWSER_PACKAGES.contains(normalizedPkg)
    }

    fun recordPinningFailure(appPackage: String, sniHostname: String, reason: String) {
        val normalizedPkg = appPackage.trim().lowercase(Locale.ROOT)
        val normalizedHost = sniHostname.trim().lowercase(Locale.ROOT)
        if (normalizedPkg.isEmpty() || normalizedPkg == "unknown" || normalizedPkg == "*" || normalizedHost.isEmpty()) {
            return
        }

        val key = PinBypassKey(normalizedPkg, normalizedHost)
        if (detectedPins.add(key)) {
            onPinDetected?.invoke(normalizedPkg, normalizedHost, reason)
        }
    }

    fun recordImmediateClientRstAfterServerHello(appPackage: String, sniHostname: String) {
        recordPinningFailure(appPackage, sniHostname, "Client RST after ServerHello")
    }

    fun shouldBypassTls(appPackage: String?, sniHostname: String?): Boolean {
        if (isDefaultBypassApp(appPackage)) {
            return true
        }
        val normalizedHost = sniHostname?.trim()?.lowercase(Locale.ROOT) ?: return false
        if (normalizedHost.isEmpty()) return false

        val normalizedPkg = appPackage?.trim()?.lowercase(Locale.ROOT)
        if (!normalizedPkg.isNullOrEmpty() && detectedPins.contains(PinBypassKey(normalizedPkg, normalizedHost))) {
            return true
        }
        return detectedPins.contains(PinBypassKey("*", normalizedHost))
    }

    fun isDefaultBypassApp(appPackage: String?): Boolean {
        val normalizedPkg = appPackage?.trim()?.lowercase(Locale.ROOT) ?: return false
        return DEFAULT_BYPASS_PACKAGES.contains(normalizedPkg)
    }

    fun isStreamingMedia(contentType: String?, rangeHeader: String? = null): Boolean {
        val normalizedType = contentType?.substringBefore(';')?.trim()?.lowercase(Locale.ROOT)
        val isMediaType = normalizedType != null && (
            normalizedType.startsWith("video/") ||
                normalizedType.startsWith("audio/") ||
                normalizedType == "application/vnd.apple.mpegurl" ||
                normalizedType == "application/dash+xml"
            )
        if (isMediaType) {
            return true
        }
        val normalizedRange = rangeHeader?.trim()?.lowercase(Locale.ROOT)
        if (normalizedRange != null && normalizedRange.startsWith("bytes=") && normalizedType != null) {
            return normalizedType.startsWith("video/") ||
                normalizedType.startsWith("audio/") ||
                normalizedType == "application/octet-stream"
        }
        return false
    }

    fun preloadEntries(entries: Collection<PinBypassKey>) {
        for (entry in entries) {
            val normalizedPkg = entry.appPackage.trim().lowercase(Locale.ROOT)
            val normalizedHost = entry.sniHostname.trim().lowercase(Locale.ROOT)
            if (normalizedPkg.isNotEmpty() && normalizedHost.isNotEmpty()) {
                detectedPins.add(PinBypassKey(normalizedPkg, normalizedHost))
            }
        }
    }

    fun getBypassEntries(): Set<PinBypassKey> {
        return detectedPins.toSet()
    }

    fun removeEntry(appPackage: String, sniHostname: String) {
        val normalizedPkg = appPackage.trim().lowercase(Locale.ROOT)
        val normalizedHost = sniHostname.trim().lowercase(Locale.ROOT)
        detectedPins.remove(PinBypassKey(normalizedPkg, normalizedHost))
    }

    fun clearDetectedEntries() {
        detectedPins.clear()
    }

    companion object {
        const val ALERT_HANDSHAKE_FAILURE = 40
        const val ALERT_BAD_CERTIFICATE = 42
        const val ALERT_CERTIFICATE_UNKNOWN = 46
        const val ALERT_UNKNOWN_CA = 48

        val BROWSER_PACKAGES: Set<String> = setOf(
            "com.android.chrome",
            "com.chrome.beta",
            "com.chrome.dev",
            "com.chrome.canary",
            "org.chromium.chrome",
            "org.chromium.webview_shell",
            "app.vanadium.browser",
            "org.mozilla.firefox",
            "org.mozilla.firefox_beta",
            "org.mozilla.fenix",
            "org.mozilla.focus",
            "org.torproject.torbrowser",
            "com.brave.browser",
            "com.brave.browser_beta",
            "com.brave.browser_nightly",
            "com.microsoft.emmx",
            "com.opera.browser",
            "com.opera.mini.native",
            "com.vivaldi.browser",
            "com.vivaldi.browser.snapshot",
            "com.kiwibrowser.browser",
            "com.kiwibrowser.browser.dev",
            "com.duckduckgo.mobile.android",
            "com.sec.android.app.sbrowser",
            "com.sec.android.app.sbrowser.beta",
            "mark.via.gp",
            "org.cromite.cromite",
            "org.bromite.bromite",
            "com.google.android.webview",
            "com.android.webview"
        )

        val DEFAULT_BYPASS_PACKAGES: Set<String> = setOf(
            "com.google.android.gms",
            "com.google.android.gsf",
            "com.android.vending",
            "app.revanced.android.gms",
            "com.mgoogle.android.gms",
            "com.whatsapp",
            "org.thoughtcrime.securesms",
            "org.telegram.messenger",
            "com.reddit.frontpage",
            "com.paypal.android.p2pmobile",
            "com.venmo",
            "com.squareup.cash",
            "com.chase.sig.android",
            "com.infonow.bofa",
            "com.wf.wellsfargomobile",
            "com.netflix.mediaclient",
            "com.spotify.music",
            "com.google.android.youtube",
            "com.google.android.apps.youtube.music",
            "app.revanced.android.youtube",
            "app.revanced.android.apps.youtube.music",
            "app.morphe.android.youtube",
            "app.morphe.android.apps.youtube.music",
            "us.zoom.videomeetings"
        )
    }
}
