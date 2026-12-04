package com.example.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface DnsQueryLogDao {
    @Query("SELECT * FROM dns_query_logs ORDER BY timestamp DESC LIMIT 250")
    fun observeRecentLogs(): Flow<List<DnsQueryLogEntity>>

    @Query("SELECT * FROM dns_query_logs WHERE isBlocked = 1 ORDER BY timestamp DESC LIMIT 15")
    fun observeRecentlyBlocked(): Flow<List<DnsQueryLogEntity>>

    @Query("SELECT COUNT(*) FROM dns_query_logs WHERE isCurrentSession = 1 AND isBlocked = 1")
    fun observeSessionBlockedCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM dns_query_logs WHERE isCurrentSession = 1")
    fun observeSessionQueriesCount(): Flow<Int>

    @Query(
        """
        SELECT domain, category, COUNT(*) as blockCount 
        FROM dns_query_logs 
        WHERE isBlocked = 1 
        GROUP BY domain 
        ORDER BY blockCount DESC 
        LIMIT 8
        """
    )
    fun observeTopBlockedDomains(): Flow<List<DomainBlockCount>>

    @Query(
        """
        SELECT category, COUNT(*) as blockCount 
        FROM dns_query_logs 
        WHERE isBlocked = 1 
        GROUP BY category 
        ORDER BY blockCount DESC
        """
    )
    fun observeBlockedByCategory(): Flow<List<CategoryBlockCount>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertLog(log: DnsQueryLogEntity): Long

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertLogs(logs: List<DnsQueryLogEntity>)

    @Query("UPDATE dns_query_logs SET isCurrentSession = 0 WHERE isCurrentSession = 1")
    suspend fun archiveCurrentSession()

    @Query("DELETE FROM dns_query_logs")
    suspend fun clearAllLogs()

    @Query("SELECT COUNT(*) FROM dns_query_logs")
    suspend fun getLogCount(): Int
}

@Dao
interface CustomDomainRuleDao {
    @Query("SELECT * FROM custom_domain_rules ORDER BY createdAt DESC")
    fun observeAllRules(): Flow<List<CustomDomainRuleEntity>>

    @Query("SELECT * FROM custom_domain_rules")
    suspend fun getAllRulesImmediate(): List<CustomDomainRuleEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertRule(rule: CustomDomainRuleEntity)

    @Query("DELETE FROM custom_domain_rules WHERE domain = :domain")
    suspend fun deleteRuleByDomain(domain: String)

    @Query("DELETE FROM custom_domain_rules WHERE id = :id")
    suspend fun deleteRuleById(id: Long)
}

@Dao
interface BlocklistPackDao {
    @Query("SELECT * FROM blocklist_packs ORDER BY domainCount DESC")
    fun observeAllPacks(): Flow<List<BlocklistPackEntity>>

    @Query("SELECT * FROM blocklist_packs")
    suspend fun getAllPacksImmediate(): List<BlocklistPackEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertPacks(packs: List<BlocklistPackEntity>)

    @Update
    suspend fun updatePack(pack: BlocklistPackEntity)

    @Query("UPDATE blocklist_packs SET isEnabled = :enabled, lastUpdated = :timestamp WHERE id = :packId")
    suspend fun setPackEnabled(packId: String, enabled: Boolean, timestamp: Long = System.currentTimeMillis())
}

@Dao
interface BypassAppDao {
    @Query("SELECT * FROM bypass_apps ORDER BY appName ASC")
    fun observeBypassApps(): Flow<List<BypassAppEntity>>

    @Query("SELECT * FROM bypass_apps WHERE isBypassed = 1")
    suspend fun getActiveBypassAppsImmediate(): List<BypassAppEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertBypassApp(app: BypassAppEntity)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertInitialApps(apps: List<BypassAppEntity>)
}
