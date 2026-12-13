package com.pourdata.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionStatsTest {

    @Test
    fun `default SessionStats initializes request and header counters to zero`() {
        val stats = SessionStats()
        assertEquals(0L, stats.bytesSaved)
        assertEquals(0L, stats.totalRequests)
        assertEquals(0L, stats.headersOptimized)
    }

    @Test
    fun `SessionStats copy updates totalRequests and headersOptimized`() {
        val initial = SessionStats()
        val updated = initial.copy(
            totalRequests = initial.totalRequests + 3L,
            headersOptimized = initial.headersOptimized + 2L
        )
        assertEquals(3L, updated.totalRequests)
        assertEquals(2L, updated.headersOptimized)
    }

    @Test
    fun `default AppSettings enables localCdnAllowVersionFallback`() {
        val defaults = AppSettings()
        assertTrue(defaults.localCdnAllowVersionFallback)
        assertEquals(false, defaults.rootCaAutoInstallEnabled)
    }
}
