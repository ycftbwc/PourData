package com.pourdata.app

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.pourdata.app.data.AppRuleEntity
import com.pourdata.app.data.BypassHostEntity
import com.pourdata.app.data.ConnectionLogEntity
import com.pourdata.app.data.DailyStatEntity
import com.pourdata.app.data.DomainRuleEntity
import com.pourdata.app.data.PourDataDatabase
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PourDataDatabaseTest {

    private lateinit var db: PourDataDatabase

    @Before
    fun createDb() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        db = Room.inMemoryDatabaseBuilder(context, PourDataDatabase::class.java)
            .allowMainThreadQueries()
            .build()
    }

    @After
    fun closeDb() {
        db.close()
    }

    @Test
    fun dailyStatDao_crud() = runBlocking {
        val dao = db.dailyStatDao()
        val stat = DailyStatEntity(
            dateKey = "2026-04-12",
            bytesSaved = 1024L,
            latencySavedMs = 150L,
            trackersBlocked = 5L,
            localCdnHits = 2L
        )
        dao.upsert(stat)

        val fetched = dao.getByDate("2026-04-12")
        assertNotNull(fetched)
        assertEquals(1024L, fetched!!.bytesSaved)

        val updated = stat.copy(bytesSaved = 2048L)
        dao.upsert(updated)
        assertEquals(2048L, dao.getByDate("2026-04-12")?.bytesSaved)

        val last14 = dao.getLast14Days().first()
        assertEquals(1, last14.size)

        val totals = dao.getTotals().first()
        assertEquals(2048L, totals?.bytesSaved)
    }

    @Test
    fun connectionLogDao_crud() = runBlocking {
        val dao = db.connectionLogDao()
        dao.insert(
            ConnectionLogEntity(
                timestampMs = 1000L,
                appPackage = "com.example.browser",
                host = "ads.tracker.com",
                path = "/pixel.js",
                action = "BLOCKED",
                reason = "Tracker",
                bytesSaved = 4096L
            )
        )
        dao.insert(
            ConnectionLogEntity(
                timestampMs = 2000L,
                appPackage = "com.example.browser",
                host = "cdnjs.cloudflare.com",
                path = "/jquery.min.js",
                action = "LOCAL_CDN",
                reason = "jQuery",
                bytesSaved = 88000L
            )
        )

        val logs = dao.getRecentLogs(limit = 10).first()
        assertEquals(2, logs.size)
        assertEquals("cdnjs.cloudflare.com", logs[0].host)

        val topApps = dao.getTopSavingApps(limit = 5).first()
        assertEquals("com.example.browser", topApps[0].label)
        assertEquals(92096L, topApps[0].bytesSaved)

        dao.trimOldLogs(keepCount = 1)
        assertEquals(1, dao.getRecentLogs(limit = 10).first().size)

        dao.clearAll()
        assertTrue(dao.getRecentLogs(limit = 10).first().isEmpty())
    }

    @Test
    fun appRuleDao_crud() = runBlocking {
        val dao = db.appRuleDao()
        val rule = AppRuleEntity(
            packageName = "com.example.app",
            appLabel = "Example App",
            meteredOnly = true,
            vpnBypass = false,
            mitmBypass = true
        )
        dao.upsert(rule)

        val all = dao.getAll()
        assertEquals(1, all.size)
        assertTrue(all[0].mitmBypass)

        dao.delete("com.example.app")
        assertTrue(dao.getAll().isEmpty())
    }

    @Test
    fun domainRuleDao_crud() = runBlocking {
        val dao = db.domainRuleDao()
        val rule = DomainRuleEntity(domain = "example.com", isWhitelisted = true)
        dao.upsert(rule)

        assertEquals(1, dao.getAll().size)
        assertEquals("example.com", dao.observeAll().first()[0].domain)

        dao.delete("example.com")
        assertTrue(dao.getAll().isEmpty())
    }

    @Test
    fun bypassHostDao_crud() = runBlocking {
        val dao = db.bypassHostDao()
        val cfHost = BypassHostEntity(
            key = "cf:protected.example.com",
            type = "CLOUDFLARE",
            host = "protected.example.com",
            reason = "cf-mitigated: challenge"
        )
        val pinHost = BypassHostEntity(
            key = "pin:com.example.app:api.example.com",
            type = "CERT_PINNING",
            host = "api.example.com",
            appPackage = "com.example.app",
            reason = "TLS alert 48"
        )
        dao.upsert(cfHost)
        dao.upsert(pinHost)

        assertEquals(2, dao.getAll().size)

        dao.clearByType("CLOUDFLARE")
        val remaining = dao.getAll()
        assertEquals(1, remaining.size)
        assertEquals("CERT_PINNING", remaining[0].type)

        dao.deleteByKey("pin:com.example.app:api.example.com")
        assertTrue(dao.getAll().isEmpty())

        dao.upsert(cfHost)
        dao.clearAll()
        assertTrue(dao.getAll().isEmpty())
    }
}
