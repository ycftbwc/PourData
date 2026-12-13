package com.pourdata.app.data

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class StatsRepository(private val db: PourDataDatabase) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _sessionStats = MutableStateFlow(SessionStats())
    val sessionStats: StateFlow<SessionStats> = _sessionStats.asStateFlow()

    val last14Days: Flow<List<DailyStatEntity>> = db.dailyStatDao().getLast14Days()
    val recentLogs: Flow<List<ConnectionLogEntity>> = db.connectionLogDao().getRecentLogs()
    val totalLogCount: Flow<Int> = db.connectionLogDao().getTotalCount()
    val topApps: Flow<List<TopSavingItem>> = db.connectionLogDao().getTopSavingApps()
    val topDomains: Flow<List<TopSavingItem>> = db.connectionLogDao().getTopSavingDomains()
    val bypassHosts: Flow<List<BypassHostEntity>> = db.bypassHostDao().observeAll()
    val appRules: Flow<List<AppRuleEntity>> = db.appRuleDao().observeAll()
    val domainRules: Flow<List<DomainRuleEntity>> = db.domainRuleDao().observeAll()
    val filterLists: Flow<List<FilterListEntity>> = db.filterListDao().observeAll()

    fun recordEvent(
        appPackage: String,
        host: String,
        path: String = "",
        action: String,
        reason: String = "",
        bytesSaved: Long = 0L,
        latencySavedMs: Long = 0L,
        trackersDelta: Long = 0L,
        localCdnDelta: Long = 0L,
        fontsDelta: Long = 0L,
        paramsDelta: Long = 0L,
        cacheDelta: Long = 0L,
        requestsDelta: Long = 0L,
        headersDelta: Long = 0L
    ) {
        _sessionStats.update { current ->
            current.copy(
                bytesSaved = current.bytesSaved + bytesSaved,
                latencySavedMs = current.latencySavedMs + latencySavedMs,
                trackersBlocked = current.trackersBlocked + trackersDelta,
                localCdnHits = current.localCdnHits + localCdnDelta,
                fontsDropped = current.fontsDropped + fontsDelta,
                paramsStripped = current.paramsStripped + paramsDelta,
                cacheHits = current.cacheHits + cacheDelta,
                totalRequests = current.totalRequests + requestsDelta,
                headersOptimized = current.headersOptimized + headersDelta
            )
        }

        val now = System.currentTimeMillis()
        val dateKey = todayDateKey(now)

        scope.launch {
            val log = ConnectionLogEntity(
                timestampMs = now,
                appPackage = appPackage,
                host = host,
                path = path,
                action = action,
                reason = reason,
                bytesSaved = bytesSaved
            )
            db.connectionLogDao().insert(log)
            db.connectionLogDao().trimOldLogs()

            val existing = db.dailyStatDao().getByDate(dateKey) ?: DailyStatEntity(dateKey = dateKey)
            val updated = existing.copy(
                bytesSaved = existing.bytesSaved + bytesSaved,
                latencySavedMs = existing.latencySavedMs + latencySavedMs,
                trackersBlocked = existing.trackersBlocked + trackersDelta,
                localCdnHits = existing.localCdnHits + localCdnDelta,
                fontsDropped = existing.fontsDropped + fontsDelta,
                paramsStripped = existing.paramsStripped + paramsDelta,
                cacheHits = existing.cacheHits + cacheDelta
            )
            db.dailyStatDao().upsert(updated)
        }
    }

    fun resetSessionStats() {
        _sessionStats.value = SessionStats()
    }

    fun recordBypassHost(type: String, host: String, appPackage: String, reason: String) {
        val key = "$type:$host:$appPackage"
        scope.launch {
            db.bypassHostDao().upsert(
                BypassHostEntity(
                    key = key,
                    type = type,
                    host = host,
                    appPackage = appPackage,
                    reason = reason,
                    detectedAtMs = System.currentTimeMillis()
                )
            )
        }
    }

    fun clearLogs() {
        scope.launch {
            db.connectionLogDao().clearAll()
        }
    }

    fun seedDefaultFilterListsIfEmpty() {
        scope.launch {
            val existing = db.filterListDao().getAll()
            if (existing.isEmpty()) {
                val defaults = listOf(
                    FilterListEntity(
                        id = "bundled_default",
                        name = "PourData Bundled Blocklist",
                        url = "asset://filters/default_blocklist.txt",
                        enabled = true,
                        domainCount = 0,
                        lastUpdatedMs = System.currentTimeMillis(),
                        lastStatus = "Bundled"
                    ),
                    FilterListEntity(
                        id = "stevenblack_hosts",
                        name = "StevenBlack Unified Hosts",
                        url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
                        enabled = false,
                        domainCount = 0,
                        lastUpdatedMs = 0L,
                        lastStatus = "Not downloaded"
                    ),
                    FilterListEntity(
                        id = "oisd_small",
                        name = "OISD Small",
                        url = "https://small.oisd.nl/domainswild2",
                        enabled = false,
                        domainCount = 0,
                        lastUpdatedMs = 0L,
                        lastStatus = "Not downloaded"
                    )
                )
                db.filterListDao().upsertAll(defaults)
            }
        }
    }

    private fun todayDateKey(timestampMs: Long): String {
        val formatter = SimpleDateFormat("yyyy-MM-dd", Locale.US)
        return formatter.format(Date(timestampMs))
    }
}
