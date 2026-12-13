package com.pourdata.app.data

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "daily_stats")
data class DailyStatEntity(
    @PrimaryKey val dateKey: String,
    val bytesSaved: Long = 0L,
    val latencySavedMs: Long = 0L,
    val trackersBlocked: Long = 0L,
    val localCdnHits: Long = 0L,
    val fontsDropped: Long = 0L,
    val paramsStripped: Long = 0L,
    val cacheHits: Long = 0L
)

@Entity(tableName = "connection_logs")
data class ConnectionLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val timestampMs: Long,
    val appPackage: String,
    val host: String,
    val path: String = "",
    val action: String,
    val reason: String = "",
    val bytesSaved: Long = 0L
)

@Entity(tableName = "app_rules")
data class AppRuleEntity(
    @PrimaryKey val packageName: String,
    val appLabel: String,
    val meteredOnly: Boolean = false,
    val vpnBypass: Boolean = false,
    val mitmBypass: Boolean = false,
    val backgroundThrottled: Boolean = false
)

@Entity(tableName = "domain_rules")
data class DomainRuleEntity(
    @PrimaryKey val domain: String,
    val isWhitelisted: Boolean = true,
    val createdAtMs: Long = System.currentTimeMillis()
)

@Entity(tableName = "bypass_hosts")
data class BypassHostEntity(
    @PrimaryKey val key: String,
    val type: String,
    val host: String,
    val appPackage: String = "",
    val reason: String = "",
    val detectedAtMs: Long = System.currentTimeMillis()
)

@Entity(tableName = "filter_lists")
data class FilterListEntity(
    @PrimaryKey val id: String,
    val name: String,
    val url: String,
    val enabled: Boolean = true,
    val domainCount: Int = 0,
    val lastUpdatedMs: Long = 0L,
    val lastStatus: String = "Bundled"
)

data class TopSavingItem(
    val label: String,
    val totalBytesSaved: Long,
    val hitCount: Int
)

data class SessionStats(
    val bytesSaved: Long = 0L,
    val latencySavedMs: Long = 0L,
    val trackersBlocked: Long = 0L,
    val localCdnHits: Long = 0L,
    val fontsDropped: Long = 0L,
    val paramsStripped: Long = 0L,
    val cacheHits: Long = 0L,
    val totalRequests: Long = 0L,
    val headersOptimized: Long = 0L
)
