package com.pourdata.app.rules

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RulesEngineTest {

    @Test
    fun urlTrackingParamStripperStripsTrackersAndPreservesFunctionalParamsAndFragment() {
        val input = "https://example.com/article?id=123&utm_source=twitter&utm_medium=social&page=2&fbclid=IwAR0abc&gclid=xyz&q=pour+data&igshid=12345&si=share99&twclid=tw1&sort=asc#section"
        val result = UrlTrackingParamStripper.stripTrackingParams(input)

        assertEquals(
            "https://example.com/article?id=123&page=2&q=pour+data&sort=asc#section",
            result.cleanedUrl
        )
        assertEquals(7, result.strippedCount)
        assertEquals(
            listOf("utm_source", "utm_medium", "fbclid", "gclid", "igshid", "si", "twclid"),
            result.strippedParams
        )
    }

    @Test
    fun urlTrackingParamStripperStripsAllParamsLeavesCleanUrlWithFragment() {
        val input = "https://example.com/page?utm_campaign=spring&fbclid=abc#top"
        val result = UrlTrackingParamStripper.stripTrackingParams(input)

        assertEquals("https://example.com/page#top", result.cleanedUrl)
        assertEquals(2, result.strippedCount)
    }

    @Test
    fun webFontFilterDropsStandardWebFonts() {
        val filter = WebFontFilter()
        val extensions = listOf(
            "https://cdn.example.com/fonts/roboto.woff2",
            "https://cdn.example.com/fonts/roboto.woff",
            "https://cdn.example.com/fonts/roboto.ttf",
            "https://cdn.example.com/fonts/roboto.otf"
        )

        for (url in extensions) {
            val decision = filter.evaluate(url, keepIconFonts = true)
            assertTrue("Expected $url to be dropped", decision.shouldDrop)
        }
    }

    @Test
    fun webFontFilterIconFontWhitelistToggle() {
        val filter = WebFontFilter()
        val iconUrls = listOf(
            "https://cdn.example.com/webfonts/fontawesome-webfont.woff2",
            "https://cdn.example.com/fonts/material-icons.woff2",
            "https://cdn.example.com/fonts/bootstrap-icons.woff",
            "https://cdn.example.com/fonts/ionicons.ttf"
        )

        for (url in iconUrls) {
            val kept = filter.evaluate(url, keepIconFonts = true)
            assertFalse("Expected $url to be kept when keepIconFonts=true", kept.shouldDrop)

            val dropped = filter.evaluate(url, keepIconFonts = false)
            assertTrue("Expected $url to be dropped when keepIconFonts=false", dropped.shouldDrop)
        }
    }

    @Test
    fun headerOptimizerInjectsSaveDataUpgradesImageAcceptAndPreservesUserAgent() {
        val optimizer = HeaderOptimizer()
        val nativeUa = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36"
        val inputHeaders = mapOf(
            "User-Agent" to nativeUa,
            "Accept" to "image/png,image/jpeg,*/*",
            "X-Custom" to "value"
        )

        val optimized = optimizer.optimizeRequestHeaders(
            headers = inputHeaders,
            path = "/images/hero.jpg",
            enableSaveData = true,
            enableModernImageAccept = true
        )

        assertEquals("on", optimized["Save-Data"])
        assertEquals("image/avif,image/webp,*/*;q=0.8", optimized["Accept"])
        assertEquals(nativeUa, optimized["User-Agent"])
        assertEquals("value", optimized["X-Custom"])
    }

    @Test
    fun filterListParserParsesHostsAndAdGuardLinesAndIgnoresCommentsAndLocalhost() {
        val raw = """
            # Comment line
            ! AdGuard comment
            127.0.0.1 localhost
            0.0.0.0 localhost.localdomain
            0.0.0.0 ads.doubleclick.net
            127.0.0.1 tracker.example.com # inline comment
            ||metrics.example.org^
            ||telemetry.example.net^${'$'}third-party
        """.trimIndent()

        val parsed = FilterListParser.parseHostsOrDomains(raw)

        assertEquals(
            setOf(
                "ads.doubleclick.net",
                "tracker.example.com",
                "metrics.example.org",
                "telemetry.example.net"
            ),
            parsed
        )
    }
}
