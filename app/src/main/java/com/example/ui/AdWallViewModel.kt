package com.example.ui

import android.app.Application
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PowerManager
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.AdWallRepository
import com.example.data.BlocklistPackEntity
import com.example.data.BypassAppEntity
import com.example.data.CategoryBlockCount
import com.example.data.CustomDomainRuleEntity
import com.example.data.DnsMatchDecision
import com.example.data.DnsQueryLogEntity
import com.example.data.DnsRuleMatcher
import com.example.data.DomainBlockCount
import com.example.data.ProtectionStatus
import com.example.data.ProtectionTelemetryState
import com.example.vpn.AdWallVpnService
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

enum class AdWallTab {
    DASHBOARD,
    QUERY_LOG,
    ANALYTICS,
    RULES,
    APP_BYPASS
}

enum class LogFilter {
    ALL,
    BLOCKED,
    ALLOWED
}

data class SetupHealthStatus(
    val vpnPermissionReady: Boolean = true,
    val batteryOptimizationIgnored: Boolean = false,
    val notificationsAllowed: Boolean = true,
    val alwaysOnConfigured: Boolean = false
) {
    val completedCount: Int
        get() = listOf(
            vpnPermissionReady,
            batteryOptimizationIgnored,
            notificationsAllowed,
            alwaysOnConfigured
        ).count { it }
}

class AdWallViewModel(application: Application) : AndroidViewModel(application) {

    private val appContext: Context = application.applicationContext
    val repository: AdWallRepository = AdWallRepository.getInstance(appContext)

    private val _currentTab = MutableStateFlow(AdWallTab.DASHBOARD)
    val currentTab: StateFlow<AdWallTab> = _currentTab.asStateFlow()

    // 0 = Live Queries, 1 = Stats & Trends
    private val _activitySegment = MutableStateFlow(0)
    val activitySegment: StateFlow<Int> = _activitySegment.asStateFlow()

    // 0 = Blocklists, 1 = Allowlist, 2 = Denylist, 3 = App Bypass
    private val _rulesSegment = MutableStateFlow(0)
    val rulesSegment: StateFlow<Int> = _rulesSegment.asStateFlow()

    private val _showSetupSheet = MutableStateFlow(false)
    val showSetupSheet: StateFlow<Boolean> = _showSetupSheet.asStateFlow()

    private val _setupHealth = MutableStateFlow(SetupHealthStatus())
    val setupHealth: StateFlow<SetupHealthStatus> = _setupHealth.asStateFlow()

    private val _snackbarMessage = MutableStateFlow<String?>(null)
    val snackbarMessage: StateFlow<String?> = _snackbarMessage.asStateFlow()

    private val _lastWhitelistedDomain = MutableStateFlow<String?>(null)
    val lastWhitelistedDomain: StateFlow<String?> = _lastWhitelistedDomain.asStateFlow()

    private val _logSearchQuery = MutableStateFlow("")
    val logSearchQuery: StateFlow<String> = _logSearchQuery.asStateFlow()

    private val _logFilter = MutableStateFlow(LogFilter.ALL)
    val logFilter: StateFlow<LogFilter> = _logFilter.asStateFlow()

    private val _appSearchQuery = MutableStateFlow("")
    val appSearchQuery: StateFlow<String> = _appSearchQuery.asStateFlow()

    private val _lastDiagnosticResult = MutableStateFlow<DnsMatchDecision?>(null)
    val lastDiagnosticResult: StateFlow<DnsMatchDecision?> = _lastDiagnosticResult.asStateFlow()

    private val _liveMonitoringPulseEnabled = MutableStateFlow(true)
    val liveMonitoringPulseEnabled: StateFlow<Boolean> = _liveMonitoringPulseEnabled.asStateFlow()

    val telemetryState: StateFlow<ProtectionTelemetryState> = repository.telemetryState
    val waveformPoints: StateFlow<List<Float>> = repository.waveformPoints

    val sessionBlockedCount: StateFlow<Int> = repository.sessionBlockedCountFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    val sessionQueriesCount: StateFlow<Int> = repository.sessionQueriesCountFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    val recentlyBlockedLogs: StateFlow<List<DnsQueryLogEntity>> = repository.recentlyBlockedFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val filteredQueryLogs: StateFlow<List<DnsQueryLogEntity>> = combine(
        repository.recentLogsFlow,
        _logSearchQuery,
        _logFilter
    ) { logs, query, filter ->
        logs.filter { item ->
            val matchesFilter = when (filter) {
                LogFilter.ALL -> true
                LogFilter.BLOCKED -> item.isBlocked
                LogFilter.ALLOWED -> !item.isBlocked
            }
            val matchesQuery = query.isBlank() ||
                item.domain.contains(query.trim(), ignoreCase = true) ||
                item.category.contains(query.trim(), ignoreCase = true)
            matchesFilter && matchesQuery
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val topBlockedDomains: StateFlow<List<DomainBlockCount>> = repository.topBlockedDomainsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val categoryBreakdown: StateFlow<List<CategoryBlockCount>> = repository.categoryBreakdownFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val customRules: StateFlow<List<CustomDomainRuleEntity>> = repository.customRulesFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val blocklistPacks: StateFlow<List<BlocklistPackEntity>> = repository.blocklistPacksFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val filteredBypassApps: StateFlow<List<BypassAppEntity>> = combine(
        repository.bypassAppsFlow,
        _appSearchQuery
    ) { apps, query ->
        if (query.isBlank()) {
            apps
        } else {
            apps.filter {
                it.appName.contains(query.trim(), ignoreCase = true) ||
                    it.packageName.contains(query.trim(), ignoreCase = true)
            }
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    init {
        refreshSetupHealth()
        startAmbientPulseTicker()
    }

    private fun startAmbientPulseTicker() {
        viewModelScope.launch {
            while (isActive) {
                delay(2400L)
                if (telemetryState.value.status == ProtectionStatus.PROTECTED && _liveMonitoringPulseEnabled.value) {
                    // Subtle heartbeat shift while shield is active
                    repository.pushWaveformSample(isBlocked = false)
                }
            }
        }
    }

    fun selectTab(tab: AdWallTab) {
        when (tab) {
            AdWallTab.ANALYTICS -> {
                _activitySegment.value = 1
                _currentTab.value = AdWallTab.QUERY_LOG
            }
            AdWallTab.APP_BYPASS -> {
                _rulesSegment.value = 3
                _currentTab.value = AdWallTab.RULES
            }
            else -> {
                _currentTab.value = tab
            }
        }
    }

    fun openActivityQueries() {
        _activitySegment.value = 0
        _currentTab.value = AdWallTab.QUERY_LOG
    }

    fun openActivityStats() {
        _activitySegment.value = 1
        _currentTab.value = AdWallTab.QUERY_LOG
    }

    fun setActivitySegment(segment: Int) {
        _activitySegment.value = segment
    }

    fun setRulesSegment(segment: Int) {
        _rulesSegment.value = segment
    }

    fun setSetupSheetVisible(visible: Boolean) {
        if (visible) refreshSetupHealth()
        _showSetupSheet.value = visible
    }

    fun refreshSetupHealth() {
        val powerManager = appContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val ignoringBattery = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                powerManager?.isIgnoringBatteryOptimizations(appContext.packageName) ?: false
            } else {
                true
            }
        } catch (_: Exception) {
            false
        }

        _setupHealth.value = _setupHealth.value.copy(
            batteryOptimizationIgnored = ignoringBattery || _setupHealth.value.batteryOptimizationIgnored
        )
    }

    fun markSetupStepCompleted(
        batteryOptimized: Boolean? = null,
        alwaysOnConfigured: Boolean? = null,
        notificationsAllowed: Boolean? = null
    ) {
        val current = _setupHealth.value
        val updated = current.copy(
            batteryOptimizationIgnored = batteryOptimized ?: current.batteryOptimizationIgnored,
            alwaysOnConfigured = alwaysOnConfigured ?: current.alwaysOnConfigured,
            notificationsAllowed = notificationsAllowed ?: current.notificationsAllowed
        )
        _setupHealth.value = updated
        if (updated.completedCount >= 4) {
            repository.setSetupChecklistDismissed(true)
            _snackbarMessage.value = "Background protection setup completed"
        }
    }

    fun dismissSetupBanner() {
        repository.setSetupChecklistDismissed(true)
        _showSetupSheet.value = false
    }

    fun enableProtection() {
        repository.setProtectionStatus(ProtectionStatus.PROTECTED, 0)
        val intent = Intent(appContext, AdWallVpnService::class.java).apply {
            action = AdWallVpnService.ACTION_START_VPN
        }
        try {
            ContextCompat.startForegroundService(appContext, intent)
        } catch (_: Exception) {
            try {
                appContext.startService(intent)
            } catch (_: Exception) {
            }
        }
        _snackbarMessage.value = "AdWall DNS Shield active"
    }

    fun disableProtection() {
        repository.setProtectionStatus(ProtectionStatus.UNPROTECTED, 0)
        val intent = Intent(appContext, AdWallVpnService::class.java).apply {
            action = AdWallVpnService.ACTION_STOP_VPN
        }
        try {
            appContext.startService(intent)
        } catch (_: Exception) {
        }
        _snackbarMessage.value = "AdWall protection turned off"
    }

    fun pauseProtection(seconds: Int, label: String) {
        repository.setProtectionStatus(ProtectionStatus.PAUSED, seconds)
        val intent = Intent(appContext, AdWallVpnService::class.java).apply {
            action = AdWallVpnService.ACTION_PAUSE_VPN
            putExtra(AdWallVpnService.EXTRA_PAUSE_SECONDS, seconds)
        }
        try {
            appContext.startService(intent)
        } catch (_: Exception) {
        }
        _snackbarMessage.value = "Protection paused for $label"
    }

    fun whitelistDomainFromFeed(domain: String) {
        viewModelScope.launch {
            val clean = DnsRuleMatcher.normalizeDomain(domain)
            repository.whitelistDomain(clean, "Whitelisted from Recently Blocked")
            _lastWhitelistedDomain.value = clean
            _snackbarMessage.value = "Allowlisted $clean"
        }
    }

    fun undoLastWhitelist() {
        val domain = _lastWhitelistedDomain.value ?: return
        viewModelScope.launch {
            repository.removeCustomRule(domain)
            _lastWhitelistedDomain.value = null
            _snackbarMessage.value = "Restored blocking for $domain"
        }
    }

    fun addCustomRule(domain: String, isAllowRule: Boolean, note: String = "") {
        val clean = DnsRuleMatcher.normalizeDomain(domain)
        if (clean.isEmpty() || !clean.contains('.')) {
            _snackbarMessage.value = "Enter a valid domain (e.g. ads.example.com)"
            return
        }
        viewModelScope.launch {
            if (isAllowRule) {
                repository.whitelistDomain(clean, note.ifBlank { "Custom allow rule" })
                _snackbarMessage.value = "Added $clean to Allowlist"
            } else {
                repository.denylistDomain(clean, note.ifBlank { "Custom block rule" })
                _snackbarMessage.value = "Added $clean to Denylist"
            }
        }
    }

    fun deleteCustomRule(domain: String) {
        viewModelScope.launch {
            repository.removeCustomRule(domain)
            _snackbarMessage.value = "Removed rule for $domain"
        }
    }

    fun toggleDomainAllowOrBlockFromLog(log: DnsQueryLogEntity) {
        viewModelScope.launch {
            val clean = DnsRuleMatcher.normalizeDomain(log.domain)
            if (log.isBlocked) {
                repository.whitelistDomain(clean, "Allowed from Query Log")
                _lastWhitelistedDomain.value = clean
                _snackbarMessage.value = "Allowed $clean"
            } else {
                repository.denylistDomain(clean, "Blocked from Query Log")
                _snackbarMessage.value = "Blocked $clean"
            }
        }
    }

    fun toggleBlocklistPack(pack: BlocklistPackEntity, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlocklistPackEnabled(pack.id, enabled)
            _snackbarMessage.value = if (enabled) {
                "Enabled ${pack.title}"
            } else {
                "Disabled ${pack.title}"
            }
        }
    }

    fun toggleAppBypass(app: BypassAppEntity, isBypassed: Boolean) {
        viewModelScope.launch {
            repository.setAppBypassed(app, isBypassed)
            val reloadIntent = Intent(appContext, AdWallVpnService::class.java).apply {
                action = AdWallVpnService.ACTION_RELOAD_TUNNEL
            }
            try {
                appContext.startService(reloadIntent)
            } catch (_: Exception) {
            }
            _snackbarMessage.value = if (isBypassed) {
                "${app.appName} will bypass AdWall VPN"
            } else {
                "${app.appName} is now protected by AdWall"
            }
        }
    }

    fun setLogSearchQuery(query: String) {
        _logSearchQuery.value = query
    }

    fun setLogFilter(filter: LogFilter) {
        _logFilter.value = filter
    }

    fun setAppSearchQuery(query: String) {
        _appSearchQuery.value = query
    }

    fun testOrSimulateDomainQuery(rawDomain: String) {
        val clean = DnsRuleMatcher.normalizeDomain(rawDomain)
        if (clean.isEmpty()) {
            _snackbarMessage.value = "Enter a domain to test DNS resolution"
            return
        }
        viewModelScope.launch {
            val decision = repository.recordDnsLookup(clean)
            _lastDiagnosticResult.value = decision
            _snackbarMessage.value = if (decision.isBlocked) {
                "Blocked $clean (${decision.category} • 0.0.0.0)"
            } else {
                "Allowed $clean (${decision.sourcePack})"
            }
        }
    }

    fun simulateLiveBurstTraffic() {
        viewModelScope.launch {
            val samplePool = listOf(
                "firebaselogging.googleapis.com",
                "cdn-store-icons-akamai-prd.unityads.unity3d.com",
                "api.github.com",
                "googleads.g.doubleclick.net",
                "play.googleapis.com",
                "telemetry.sdk.adjust.com",
                "cloudflare-dns.com",
                "pixel.facebook.com"
            )
            val chosen = samplePool.random()
            val decision = repository.recordDnsLookup(chosen)
            _snackbarMessage.value = if (decision.isBlocked) {
                "Sinkholed ${decision.domain}"
            } else {
                "Resolved ${decision.domain}"
            }
        }
    }

    fun resetSessionCounters() {
        viewModelScope.launch {
            repository.resetSessionStats()
            _snackbarMessage.value = "Session counters reset to 0"
        }
    }

    fun clearAllHistoryAndCounters() {
        viewModelScope.launch {
            repository.clearAllQueryHistoryAndCounters()
            _snackbarMessage.value = "All sample data, logs & counters cleared to 0"
        }
    }

    fun syncRemoteHosts() {
        viewModelScope.launch {
            _snackbarMessage.value = "Syncing live AdAway & Yoyo ad server lists..."
            val count = repository.syncLiveHostsFeedIfNeeded(force = true)
            _snackbarMessage.value = if (count > 0) {
                "Synced $count live ad & tracker domains into memory"
            } else {
                "Built-in core ad & tracker rules active"
            }
        }
    }

    fun clearSnackbar() {
        _snackbarMessage.value = null
    }
}
