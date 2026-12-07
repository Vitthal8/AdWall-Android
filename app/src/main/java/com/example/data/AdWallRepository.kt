package com.example.data

import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import kotlin.random.Random

enum class ProtectionStatus {
    PROTECTED,
    PAUSED,
    UNPROTECTED
}

data class ProtectionTelemetryState(
    val status: ProtectionStatus = ProtectionStatus.PROTECTED,
    val pauseRemainingSeconds: Int = 0,
    val allTimeBlocked: Int = 0,
    val allTimeQueries: Int = 0,
    val lastPulseSpikeTimestamp: Long = 0L,
    val lastBlockedDomain: String = "",
    val activeDnsServer: String = "10.111.222.2 (Local Sinkhole)",
    val setupChecklistDismissed: Boolean = false,
    val syncedRemoteDomainsCount: Int = 0,
    val isSyncingHosts: Boolean = false
)

class AdWallRepository private constructor(
    private val context: Context,
    private val database: AdWallDatabase
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val prefs: SharedPreferences =
        context.getSharedPreferences("adwall_prefs_v3", Context.MODE_PRIVATE)

    val ruleMatcher = DnsRuleMatcher()

    private val _telemetryState = MutableStateFlow(
        ProtectionTelemetryState(
            status = ProtectionStatus.valueOf(
                prefs.getString(KEY_STATUS, ProtectionStatus.PROTECTED.name)
                    ?: ProtectionStatus.PROTECTED.name
            ),
            allTimeBlocked = prefs.getInt(KEY_ALL_TIME_BLOCKED, 0),
            allTimeQueries = prefs.getInt(KEY_ALL_TIME_QUERIES, 0),
            setupChecklistDismissed = prefs.getBoolean(KEY_SETUP_DISMISSED, false),
            syncedRemoteDomainsCount = prefs.getInt(KEY_SYNCED_HOSTS_COUNT, 0)
        )
    )
    val telemetryState: StateFlow<ProtectionTelemetryState> = _telemetryState.asStateFlow()

    private val _waveformPoints = MutableStateFlow(
        List(32) { 0.02f }
    )
    val waveformPoints: StateFlow<List<Float>> = _waveformPoints.asStateFlow()

    val recentLogsFlow: Flow<List<DnsQueryLogEntity>> = database.dnsQueryLogDao().observeRecentLogs()
    val recentlyBlockedFlow: Flow<List<DnsQueryLogEntity>> = database.dnsQueryLogDao().observeRecentlyBlocked()
    val sessionBlockedCountFlow: Flow<Int> = database.dnsQueryLogDao().observeSessionBlockedCount()
    val sessionQueriesCountFlow: Flow<Int> = database.dnsQueryLogDao().observeSessionQueriesCount()
    val topBlockedDomainsFlow: Flow<List<DomainBlockCount>> = database.dnsQueryLogDao().observeTopBlockedDomains()
    val categoryBreakdownFlow: Flow<List<CategoryBlockCount>> = database.dnsQueryLogDao().observeBlockedByCategory()

    val customRulesFlow: Flow<List<CustomDomainRuleEntity>> = database.customDomainRuleDao().observeAllRules()
    val blocklistPacksFlow: Flow<List<BlocklistPackEntity>> = database.blocklistPackDao().observeAllPacks()
    val bypassAppsFlow: Flow<List<BypassAppEntity>> = database.bypassAppDao().observeBypassApps()

    init {
        scope.launch {
            seedInitialDataIfNeeded()
            syncRuleMatcher()
            syncLiveHostsFeedIfNeeded()
        }
        scope.launch {
            customRulesFlow.collect { rules ->
                ruleMatcher.updateCustomRules(rules)
            }
        }
        scope.launch {
            blocklistPacksFlow.collect { packs ->
                if (packs.isNotEmpty()) {
                    ruleMatcher.updateEnabledPacks(packs)
                }
            }
        }
    }

    private suspend fun seedInitialDataIfNeeded() {
        val migratedV3 = prefs.getBoolean(KEY_OPEN_BLOCKLISTS_MIGRATED_V3, false)
        if (!migratedV3) {
            // Replace old blocklist pack rows with the exact 7 open blocklists from the reference screenshot:
            // OISD, AdGuard DNS filter, EasyList, EasyPrivacy, ShadowWhisperer Tracking, NoTrack Malware (quidsup), NoCoin
            val existingPacks = database.blocklistPackDao().getAllPacksImmediate()
            val expectedIds = DnsRuleMatcher.DEFAULT_BLOCKLIST_PACKS.map { it.id }.toSet()
            if (existingPacks.map { it.id }.toSet() != expectedIds) {
                database.clearAllTables()
            }
            database.blocklistPackDao().insertPacks(DnsRuleMatcher.DEFAULT_BLOCKLIST_PACKS)
            prefs.edit()
                .putBoolean(KEY_OPEN_BLOCKLISTS_MIGRATED_V3, true)
                .apply()
        } else {
            val existingPacks = database.blocklistPackDao().getAllPacksImmediate()
            if (existingPacks.isEmpty()) {
                database.blocklistPackDao().insertPacks(DnsRuleMatcher.DEFAULT_BLOCKLIST_PACKS)
            }
        }

        discoverInstalledApps()
    }

    suspend fun syncRuleMatcher() {
        val rules = database.customDomainRuleDao().getAllRulesImmediate()
        val packs = database.blocklistPackDao().getAllPacksImmediate()
        ruleMatcher.updateCustomRules(rules)
        if (packs.isNotEmpty()) {
            ruleMatcher.updateEnabledPacks(packs)
        }
    }

    /**
     * Downloads real live open blocklists matching the 7 reference lists
     * (OISD small, ShadowWhisperer Tracking, NoTrack Malware, NoCoin) in the background.
     */
    suspend fun syncLiveHostsFeedIfNeeded(force: Boolean = false): Int = withContext(Dispatchers.IO) {
        if (_telemetryState.value.isSyncingHosts && !force) return@withContext 0
        _telemetryState.value = _telemetryState.value.copy(isSyncingHosts = true)
        var loadedCount = 0
        try {
            data class FeedSpec(
                val url: String,
                val packId: String,
                val packTitle: String,
                val category: String
            )

            val feeds = listOf(
                FeedSpec(
                    url = "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt",
                    packId = DnsRuleMatcher.PACK_NOCOIN,
                    packTitle = "NoCoin",
                    category = "Malware"
                ),
                FeedSpec(
                    url = "https://gitlab.com/quidsup/notrack-blocklists/-/raw/master/malware.hosts",
                    packId = DnsRuleMatcher.PACK_NOTRACK_MALWARE,
                    packTitle = "NoTrack Malware (quidsup)",
                    category = "Malware"
                ),
                FeedSpec(
                    url = "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Tracking",
                    packId = DnsRuleMatcher.PACK_SHADOWWHISPERER,
                    packTitle = "ShadowWhisperer Tracking",
                    category = "Trackers"
                ),
                FeedSpec(
                    url = "https://small.oisd.nl/domainswild2",
                    packId = DnsRuleMatcher.PACK_OISD,
                    packTitle = "OISD",
                    category = "Ads"
                )
            )

            for (feed in feeds) {
                var conn: HttpURLConnection? = null
                try {
                    val parsedDomains = mutableListOf<String>()
                    conn = (URL(feed.url).openConnection() as HttpURLConnection).apply {
                        connectTimeout = 5000
                        readTimeout = 5000
                        requestMethod = "GET"
                        setRequestProperty("User-Agent", "AdWall-Android/1.0")
                    }
                    if (conn.responseCode == 200) {
                        BufferedReader(InputStreamReader(conn.inputStream)).use { reader ->
                            var line: String? = reader.readLine()
                            var lineCount = 0
                            while (line != null && lineCount < 35000) {
                                val trimmed = line!!.trim()
                                if (trimmed.isNotEmpty() && !trimmed.startsWith("#") && !trimmed.startsWith("!")) {
                                    val parts = trimmed.split(Regex("\\s+"))
                                    val candidate = if (parts.size >= 2 && (parts[0] == "127.0.0.1" || parts[0] == "0.0.0.0")) {
                                        parts[1]
                                    } else {
                                        parts[0]
                                    }
                                    if (candidate.contains('.') && candidate != "0.0.0.0" && candidate != "127.0.0.1") {
                                        parsedDomains.add(candidate)
                                        lineCount++
                                    }
                                }
                                line = reader.readLine()
                            }
                        }
                    }
                    if (parsedDomains.isNotEmpty()) {
                        loadedCount += ruleMatcher.addRemoteSyncedHosts(
                            hosts = parsedDomains,
                            packId = feed.packId,
                            packTitle = feed.packTitle,
                            category = feed.category
                        )
                    }
                } catch (_: Exception) {
                } finally {
                    conn?.disconnect()
                }
            }

            if (loadedCount > 0) {
                prefs.edit().putInt(KEY_SYNCED_HOSTS_COUNT, loadedCount).apply()
            }
        } catch (_: Exception) {
        } finally {
            _telemetryState.value = _telemetryState.value.copy(
                isSyncingHosts = false,
                syncedRemoteDomainsCount = prefs.getInt(KEY_SYNCED_HOSTS_COUNT, loadedCount)
            )
        }
        loadedCount
    }

    suspend fun discoverInstalledApps() = withContext(Dispatchers.IO) {
        try {
            val pm: PackageManager = context.packageManager
            val mainIntent = Intent(Intent.ACTION_MAIN, null).apply {
                addCategory(Intent.CATEGORY_LAUNCHER)
            }
            val resolveInfos = pm.queryIntentActivities(mainIntent, 0)
            val discovered = resolveInfos.mapNotNull { info ->
                val pkg = info.activityInfo?.packageName ?: return@mapNotNull null
                if (pkg == context.packageName) return@mapNotNull null
                val label = info.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() } ?: pkg
                BypassAppEntity(
                    packageName = pkg,
                    appName = label,
                    isBypassed = false
                )
            }.distinctBy { it.packageName }

            if (discovered.isNotEmpty()) {
                database.bypassAppDao().insertInitialApps(discovered)
            }
        } catch (_: Exception) {
        }
    }

    fun setProtectionStatus(status: ProtectionStatus, pauseSeconds: Int = 0) {
        prefs.edit().putString(KEY_STATUS, status.name).apply()
        _telemetryState.value = _telemetryState.value.copy(
            status = status,
            pauseRemainingSeconds = pauseSeconds
        )
    }

    fun updatePauseCountdown(remainingSeconds: Int) {
        _telemetryState.value = _telemetryState.value.copy(
            pauseRemainingSeconds = remainingSeconds
        )
    }

    fun setSetupChecklistDismissed(dismissed: Boolean) {
        prefs.edit().putBoolean(KEY_SETUP_DISMISSED, dismissed).apply()
        _telemetryState.value = _telemetryState.value.copy(setupChecklistDismissed = dismissed)
    }

    fun evaluateDomainOnly(rawDomain: String): DnsMatchDecision {
        return ruleMatcher.evaluate(rawDomain)
    }

    suspend fun logResolvedPacket(decision: DnsMatchDecision, latencyMs: Int = 1) {
        val log = DnsQueryLogEntity(
            domain = decision.domain,
            isBlocked = decision.isBlocked,
            category = decision.category,
            sourcePack = decision.sourcePack,
            timestamp = System.currentTimeMillis(),
            latencyMs = if (decision.isBlocked) 1 else latencyMs.coerceAtLeast(2),
            isCurrentSession = true
        )
        database.dnsQueryLogDao().insertLog(log)

        val current = _telemetryState.value
        val newAllTimeQueries = current.allTimeQueries + 1
        val newAllTimeBlocked = if (decision.isBlocked) current.allTimeBlocked + 1 else current.allTimeBlocked

        prefs.edit()
            .putInt(KEY_ALL_TIME_QUERIES, newAllTimeQueries)
            .putInt(KEY_ALL_TIME_BLOCKED, newAllTimeBlocked)
            .apply()

        _telemetryState.value = current.copy(
            allTimeQueries = newAllTimeQueries,
            allTimeBlocked = newAllTimeBlocked,
            lastPulseSpikeTimestamp = if (decision.isBlocked) System.currentTimeMillis() else current.lastPulseSpikeTimestamp,
            lastBlockedDomain = if (decision.isBlocked) decision.domain else current.lastBlockedDomain
        )

        pushWaveformSample(isBlocked = decision.isBlocked)
    }

    suspend fun recordDnsLookup(rawDomain: String, latencyMs: Int = 1): DnsMatchDecision {
        val decision = ruleMatcher.evaluate(rawDomain)
        logResolvedPacket(decision, latencyMs)
        return decision
    }

    fun pushWaveformSample(isBlocked: Boolean) {
        val currentList = _waveformPoints.value.toMutableList()
        if (currentList.size >= 32) {
            repeat(if (isBlocked) 4 else 1) {
                if (currentList.isNotEmpty()) currentList.removeAt(0)
            }
        }
        if (isBlocked) {
            currentList.addAll(listOf(0.24f, 0.94f, 0.12f, 0.28f))
        } else {
            currentList.add(Random.nextFloat() * 0.05f)
        }
        while (currentList.size > 32) {
            currentList.removeAt(0)
        }
        _waveformPoints.value = currentList
    }

    suspend fun whitelistDomain(domain: String, note: String = "Whitelisted from dashboard") {
        val clean = DnsRuleMatcher.normalizeDomain(domain)
        if (clean.isEmpty()) return
        database.customDomainRuleDao().upsertRule(
            CustomDomainRuleEntity(
                domain = clean,
                ruleType = RuleType.ALLOW.name,
                note = note
            )
        )
    }

    suspend fun denylistDomain(domain: String, note: String = "Added custom block rule") {
        val clean = DnsRuleMatcher.normalizeDomain(domain)
        if (clean.isEmpty()) return
        database.customDomainRuleDao().upsertRule(
            CustomDomainRuleEntity(
                domain = clean,
                ruleType = RuleType.DENY.name,
                note = note
            )
        )
    }

    suspend fun removeCustomRule(domain: String) {
        val clean = DnsRuleMatcher.normalizeDomain(domain)
        database.customDomainRuleDao().deleteRuleByDomain(clean)
    }

    suspend fun setBlocklistPackEnabled(packId: String, enabled: Boolean) {
        database.blocklistPackDao().setPackEnabled(packId, enabled)
    }

    suspend fun setAppBypassed(app: BypassAppEntity, isBypassed: Boolean) {
        database.bypassAppDao().upsertBypassApp(
            app.copy(isBypassed = isBypassed, updatedAt = System.currentTimeMillis())
        )
    }

    suspend fun getDisallowedPackages(): List<String> {
        return database.bypassAppDao().getActiveBypassAppsImmediate().map { it.packageName }
    }

    suspend fun resetSessionStats() {
        database.dnsQueryLogDao().archiveCurrentSession()
    }

    suspend fun clearAllQueryHistoryAndCounters() {
        database.dnsQueryLogDao().clearAllLogs()
        prefs.edit()
            .putInt(KEY_ALL_TIME_BLOCKED, 0)
            .putInt(KEY_ALL_TIME_QUERIES, 0)
            .apply()
        _telemetryState.value = _telemetryState.value.copy(
            allTimeBlocked = 0,
            allTimeQueries = 0,
            lastBlockedDomain = ""
        )
        _waveformPoints.value = List(32) { 0.02f }
    }

    companion object {
        private const val KEY_STATUS = "protection_status"
        private const val KEY_ALL_TIME_BLOCKED = "all_time_blocked"
        private const val KEY_ALL_TIME_QUERIES = "all_time_queries"
        private const val KEY_SETUP_DISMISSED = "setup_checklist_dismissed"
        private const val KEY_OPEN_BLOCKLISTS_MIGRATED_V3 = "open_blocklists_migrated_v3"
        private const val KEY_SYNCED_HOSTS_COUNT = "synced_hosts_count"

        @Volatile
        private var INSTANCE: AdWallRepository? = null

        fun getInstance(context: Context): AdWallRepository {
            return INSTANCE ?: synchronized(this) {
                val db = AdWallDatabase.getInstance(context)
                val instance = AdWallRepository(context.applicationContext, db)
                INSTANCE = instance
                instance
            }
        }
    }
}
