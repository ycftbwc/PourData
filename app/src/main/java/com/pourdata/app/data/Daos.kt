package com.pourdata.app.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface DailyStatDao {
    @Query("SELECT * FROM daily_stats ORDER BY dateKey DESC LIMIT 14")
    fun getLast14Days(): Flow<List<DailyStatEntity>>

    @Query("SELECT * FROM daily_stats WHERE dateKey = :dateKey LIMIT 1")
    suspend fun getByDate(dateKey: String): DailyStatEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(stat: DailyStatEntity)

    @Query(
        "SELECT 'TOTAL' AS dateKey, " +
            "COALESCE(SUM(bytesSaved), 0) AS bytesSaved, " +
            "COALESCE(SUM(latencySavedMs), 0) AS latencySavedMs, " +
            "COALESCE(SUM(trackersBlocked), 0) AS trackersBlocked, " +
            "COALESCE(SUM(localCdnHits), 0) AS localCdnHits, " +
            "COALESCE(SUM(fontsDropped), 0) AS fontsDropped, " +
            "COALESCE(SUM(paramsStripped), 0) AS paramsStripped, " +
            "COALESCE(SUM(cacheHits), 0) AS cacheHits " +
            "FROM daily_stats"
    )
    fun getTotals(): Flow<DailyStatEntity?>
}

@Dao
interface ConnectionLogDao {
    @Query("SELECT * FROM connection_logs ORDER BY timestampMs DESC, id DESC LIMIT :limit")
    fun getRecentLogs(limit: Int = 200): Flow<List<ConnectionLogEntity>>

    @Query("SELECT COUNT(*) FROM connection_logs")
    fun getTotalCount(): Flow<Int>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(log: ConnectionLogEntity)

    @Query(
        "DELETE FROM connection_logs WHERE id NOT IN " +
            "(SELECT id FROM connection_logs ORDER BY timestampMs DESC, id DESC LIMIT :keepCount)"
    )
    suspend fun trimOldLogs(keepCount: Int = 500)

    @Query("DELETE FROM connection_logs")
    suspend fun clearAll()

    @Query(
        "SELECT appPackage AS label, COALESCE(SUM(bytesSaved), 0) AS totalBytesSaved, COUNT(*) AS hitCount " +
            "FROM connection_logs WHERE bytesSaved > 0 GROUP BY appPackage " +
            "ORDER BY totalBytesSaved DESC LIMIT :limit"
    )
    fun getTopSavingApps(limit: Int = 5): Flow<List<TopSavingItem>>

    @Query(
        "SELECT host AS label, COALESCE(SUM(bytesSaved), 0) AS totalBytesSaved, COUNT(*) AS hitCount " +
            "FROM connection_logs WHERE bytesSaved > 0 GROUP BY host " +
            "ORDER BY totalBytesSaved DESC LIMIT :limit"
    )
    fun getTopSavingDomains(limit: Int = 5): Flow<List<TopSavingItem>>
}

@Dao
interface AppRuleDao {
    @Query("SELECT * FROM app_rules ORDER BY appLabel ASC")
    fun observeAll(): Flow<List<AppRuleEntity>>

    @Query("SELECT * FROM app_rules ORDER BY appLabel ASC")
    suspend fun getAll(): List<AppRuleEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(rule: AppRuleEntity)

    @Query("DELETE FROM app_rules WHERE packageName = :packageName")
    suspend fun delete(packageName: String)
}

@Dao
interface DomainRuleDao {
    @Query("SELECT * FROM domain_rules ORDER BY createdAtMs DESC")
    fun observeAll(): Flow<List<DomainRuleEntity>>

    @Query("SELECT * FROM domain_rules ORDER BY createdAtMs DESC")
    suspend fun getAll(): List<DomainRuleEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(rule: DomainRuleEntity)

    @Query("DELETE FROM domain_rules WHERE domain = :domain")
    suspend fun delete(domain: String)
}

@Dao
interface BypassHostDao {
    @Query("SELECT * FROM bypass_hosts ORDER BY detectedAtMs DESC")
    fun observeAll(): Flow<List<BypassHostEntity>>

    @Query("SELECT * FROM bypass_hosts ORDER BY detectedAtMs DESC")
    suspend fun getAll(): List<BypassHostEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(host: BypassHostEntity)

    @Query("DELETE FROM bypass_hosts WHERE key = :key")
    suspend fun deleteByKey(key: String)

    @Query("DELETE FROM bypass_hosts WHERE type = :type")
    suspend fun clearByType(type: String)

    @Query("DELETE FROM bypass_hosts")
    suspend fun clearAll()
}

@Dao
interface FilterListDao {
    @Query("SELECT * FROM filter_lists ORDER BY name ASC")
    fun observeAll(): Flow<List<FilterListEntity>>

    @Query("SELECT * FROM filter_lists ORDER BY name ASC")
    suspend fun getAll(): List<FilterListEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(list: FilterListEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(lists: List<FilterListEntity>)
}
