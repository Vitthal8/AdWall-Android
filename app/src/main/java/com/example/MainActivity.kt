package com.example

import android.app.Activity
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Rule
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.example.ui.AdWallTab
import com.example.ui.AdWallViewModel
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.QueryLogScreen
import com.example.ui.screens.RulesAndListsScreen
import com.example.ui.theme.AdWallBgBottom
import com.example.ui.theme.AdWallCardSurfaceElevated
import com.example.ui.theme.AdWallNeutralBorder
import com.example.ui.theme.AdWallTealPrimary
import com.example.ui.theme.AdWallTextMuted
import com.example.ui.theme.AdWallTextPrimary
import com.example.ui.theme.AdWallTextSecondary
import com.example.ui.theme.MyApplicationTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            MyApplicationTheme {
                AdWallApp()
            }
        }
    }
}

@Composable
fun AdWallApp(
    viewModel: AdWallViewModel = viewModel()
) {
    val context = LocalContext.current
    val currentTab by viewModel.currentTab.collectAsStateWithLifecycle()
    val activitySegment by viewModel.activitySegment.collectAsStateWithLifecycle()
    val rulesSegment by viewModel.rulesSegment.collectAsStateWithLifecycle()

    val telemetry by viewModel.telemetryState.collectAsStateWithLifecycle()
    val sessionBlocked by viewModel.sessionBlockedCount.collectAsStateWithLifecycle()
    val sessionQueries by viewModel.sessionQueriesCount.collectAsStateWithLifecycle()
    val recentlyBlocked by viewModel.recentlyBlockedLogs.collectAsStateWithLifecycle()
    val waveformPoints by viewModel.waveformPoints.collectAsStateWithLifecycle()
    val setupHealth by viewModel.setupHealth.collectAsStateWithLifecycle()
    val showSetupSheet by viewModel.showSetupSheet.collectAsStateWithLifecycle()

    val filteredLogs by viewModel.filteredQueryLogs.collectAsStateWithLifecycle()
    val logSearchQuery by viewModel.logSearchQuery.collectAsStateWithLifecycle()
    val logFilter by viewModel.logFilter.collectAsStateWithLifecycle()

    val topBlockedDomains by viewModel.topBlockedDomains.collectAsStateWithLifecycle()
    val categoryBreakdown by viewModel.categoryBreakdown.collectAsStateWithLifecycle()
    val blocklistPacks by viewModel.blocklistPacks.collectAsStateWithLifecycle()
    val customRules by viewModel.customRules.collectAsStateWithLifecycle()
    val bypassApps by viewModel.filteredBypassApps.collectAsStateWithLifecycle()
    val appSearchQuery by viewModel.appSearchQuery.collectAsStateWithLifecycle()

    val snackbarMessage by viewModel.snackbarMessage.collectAsStateWithLifecycle()
    val lastWhitelistedDomain by viewModel.lastWhitelistedDomain.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }

    val vpnConsentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            viewModel.enableProtection()
        } else {
            viewModel.disableProtection()
        }
    }

    val requestVpnAndStart: () -> Unit = {
        try {
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                vpnConsentLauncher.launch(prepareIntent)
            } else {
                viewModel.enableProtection()
            }
        } catch (_: Exception) {
            viewModel.enableProtection()
        }
    }

    // Automatically establish the local DNS-over-VPN tunnel on launch if status is PROTECTED
    LaunchedEffect(Unit) {
        if (telemetry.status == com.example.data.ProtectionStatus.PROTECTED) {
            requestVpnAndStart()
        }
    }

    BackHandler(enabled = currentTab != AdWallTab.DASHBOARD) {
        viewModel.selectTab(AdWallTab.DASHBOARD)
    }

    LaunchedEffect(snackbarMessage) {
        val msg = snackbarMessage ?: return@LaunchedEffect
        val showUndo = lastWhitelistedDomain != null && msg.startsWith("Allow")
        val result = snackbarHostState.showSnackbar(
            message = msg,
            actionLabel = if (showUndo) "Undo" else null,
            duration = SnackbarDuration.Short
        )
        if (result == SnackbarResult.ActionPerformed && showUndo) {
            viewModel.undoLastWhitelist()
        }
        viewModel.clearSnackbar()
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(AdWallBgBottom)
    ) {
        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = AdWallBgBottom,
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = {
                SnackbarHost(hostState = snackbarHostState)
            },
            bottomBar = {
                Column {
                    HorizontalDivider(color = AdWallNeutralBorder, thickness = 1.dp)
                    NavigationBar(
                        containerColor = AdWallBgBottom,
                        contentColor = AdWallTextPrimary,
                        tonalElevation = 0.dp,
                        windowInsets = WindowInsets.navigationBars
                    ) {
                        val navItems = listOf(
                            Triple(AdWallTab.DASHBOARD, stringResource(R.string.nav_dashboard), Icons.Default.Shield),
                            Triple(AdWallTab.QUERY_LOG, stringResource(R.string.nav_activity), Icons.Default.Dns),
                            Triple(AdWallTab.RULES, stringResource(R.string.nav_rules), Icons.Default.Rule)
                        )
                        navItems.forEach { (tab, label, icon) ->
                            val selected = currentTab == tab
                            NavigationBarItem(
                                selected = selected,
                                onClick = { viewModel.selectTab(tab) },
                                icon = {
                                    Icon(
                                        imageVector = icon,
                                        contentDescription = label
                                    )
                                },
                                label = { Text(label) },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = AdWallTextPrimary,
                                    selectedTextColor = AdWallTextPrimary,
                                    indicatorColor = AdWallCardSurfaceElevated,
                                    unselectedIconColor = AdWallTextMuted,
                                    unselectedTextColor = AdWallTextSecondary
                                ),
                                modifier = Modifier.testTag("nav_tab_${tab.name.lowercase()}")
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                when (currentTab) {
                    AdWallTab.DASHBOARD -> {
                        DashboardScreen(
                            telemetry = telemetry,
                            sessionBlocked = sessionBlocked,
                            sessionQueries = sessionQueries,
                            recentlyBlocked = recentlyBlocked,
                            waveformPoints = waveformPoints,
                            setupHealth = setupHealth,
                            showSetupSheet = showSetupSheet,
                            onToggleProtection = { enable ->
                                if (enable) requestVpnAndStart() else viewModel.disableProtection()
                            },
                            onPauseProtection = { seconds, label ->
                                viewModel.pauseProtection(seconds, label)
                            },
                            onResumeProtection = {
                                requestVpnAndStart()
                            },
                            onOpenSetupSheet = { viewModel.setSetupSheetVisible(true) },
                            onDismissSetupSheet = { viewModel.setSetupSheetVisible(false) },
                            onMarkSetupStepCompleted = { bat, vpn, notif ->
                                viewModel.markSetupStepCompleted(bat, vpn, notif)
                            },
                            onDismissSetupBanner = { viewModel.dismissSetupBanner() },
                            onWhitelistDomain = { domain ->
                                viewModel.whitelistDomainFromFeed(domain)
                            },
                            onDomainCopied = { domain ->
                                viewModel.testOrSimulateDomainQuery(domain)
                            },
                            onNavigateToQueryLog = { viewModel.openActivityQueries() },
                            onNavigateToAnalytics = { viewModel.openActivityStats() },
                            onSimulateLiveQuery = { viewModel.simulateLiveBurstTraffic() }
                        )
                    }

                    AdWallTab.QUERY_LOG, AdWallTab.ANALYTICS -> {
                        QueryLogScreen(
                            activeSegment = activitySegment,
                            onSegmentChange = viewModel::setActivitySegment,
                            logs = filteredLogs,
                            searchQuery = logSearchQuery,
                            activeFilter = logFilter,
                            onSearchQueryChange = viewModel::setLogSearchQuery,
                            onFilterChange = viewModel::setLogFilter,
                            onToggleDomainRule = viewModel::toggleDomainAllowOrBlockFromLog,
                            onTestDomainQuery = viewModel::testOrSimulateDomainQuery,
                            onDomainCopied = {},
                            telemetry = telemetry,
                            sessionBlocked = sessionBlocked,
                            sessionQueries = sessionQueries,
                            topBlockedDomains = topBlockedDomains,
                            categoryBreakdown = categoryBreakdown,
                            onResetSession = viewModel::resetSessionCounters,
                            onClearAllData = viewModel::clearAllHistoryAndCounters
                        )
                    }

                    AdWallTab.RULES, AdWallTab.APP_BYPASS -> {
                        RulesAndListsScreen(
                            activeSegment = rulesSegment,
                            onSegmentChange = viewModel::setRulesSegment,
                            blocklistPacks = blocklistPacks,
                            customRules = customRules,
                            bypassApps = bypassApps,
                            appSearchQuery = appSearchQuery,
                            onAppSearchQueryChange = viewModel::setAppSearchQuery,
                            onTogglePack = viewModel::toggleBlocklistPack,
                            onAddCustomRule = viewModel::addCustomRule,
                            onDeleteCustomRule = viewModel::deleteCustomRule,
                            onToggleAppBypass = viewModel::toggleAppBypass
                        )
                    }
                }
            }
        }
    }
}
