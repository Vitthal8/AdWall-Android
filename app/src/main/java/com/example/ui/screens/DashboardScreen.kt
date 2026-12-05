package com.example.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import com.example.data.DnsQueryLogEntity
import com.example.data.ProtectionStatus
import com.example.data.ProtectionTelemetryState
import com.example.ui.SetupHealthStatus
import com.example.ui.components.AdWallProtectionSwitch
import com.example.ui.components.AdWallPulseHeroCanvas
import com.example.ui.theme.AdWallCardSurface
import com.example.ui.theme.AdWallCardSurfaceElevated
import com.example.ui.theme.AdWallNeutralBorder
import com.example.ui.theme.AdWallSetupBannerBg
import com.example.ui.theme.AdWallSwitchThumbDark
import com.example.ui.theme.AdWallTealBorder
import com.example.ui.theme.AdWallTealPrimary
import com.example.ui.theme.AdWallTextMuted
import com.example.ui.theme.AdWallTextPrimary
import com.example.ui.theme.AdWallTextSecondary
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.SpaceGroteskFontFamily

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DashboardScreen(
    telemetry: ProtectionTelemetryState,
    sessionBlocked: Int,
    sessionQueries: Int,
    recentlyBlocked: List<DnsQueryLogEntity>,
    waveformPoints: List<Float>,
    setupHealth: SetupHealthStatus,
    showSetupSheet: Boolean,
    onToggleProtection: (Boolean) -> Unit,
    onPauseProtection: (Int, String) -> Unit,
    onResumeProtection: () -> Unit,
    onOpenSetupSheet: () -> Unit,
    onDismissSetupSheet: () -> Unit,
    onMarkSetupStepCompleted: (Boolean?, Boolean?, Boolean?) -> Unit,
    onDismissSetupBanner: () -> Unit,
    onWhitelistDomain: (String) -> Unit,
    onDomainCopied: (String) -> Unit,
    onNavigateToQueryLog: () -> Unit,
    onNavigateToAnalytics: () -> Unit,
    onSimulateLiveQuery: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var pauseMenuExpanded by remember { mutableStateOf(false) }
    val scrollState = rememberScrollState()

    val blockedPercentage = remember(telemetry.allTimeBlocked, telemetry.allTimeQueries) {
        if (telemetry.allTimeQueries <= 0) 0
        else ((telemetry.allTimeBlocked.toDouble() / telemetry.allTimeQueries.toDouble()) * 100.0).toInt()
    }

    val statusHeadline = when (telemetry.status) {
        ProtectionStatus.PROTECTED -> stringResource(R.string.status_protected)
        ProtectionStatus.PAUSED -> stringResource(R.string.status_paused)
        ProtectionStatus.UNPROTECTED -> stringResource(R.string.status_unprotected)
    }

    val statusColor = when (telemetry.status) {
        ProtectionStatus.PROTECTED -> AdWallTextPrimary
        ProtectionStatus.PAUSED -> AdWallTextSecondary
        ProtectionStatus.UNPROTECTED -> AdWallTextMuted
    }

    val statusSubtitle = when (telemetry.status) {
        ProtectionStatus.PROTECTED -> stringResource(R.string.subtitle_protected)
        ProtectionStatus.PAUSED -> {
            val mins = telemetry.pauseRemainingSeconds / 60
            val secs = telemetry.pauseRemainingSeconds % 60
            "Protection paused • Resumes in %02d:%02d".format(mins, secs)
        }
        ProtectionStatus.UNPROTECTED -> stringResource(R.string.subtitle_unprotected)
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(bottom = 24.dp)
    ) {
        // Minimalist Header: Status Title + Flat Monochrome Switch + Subtitle + Pause Trigger
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 16.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = statusHeadline,
                    style = MaterialTheme.typography.displayLarge.copy(
                        color = statusColor,
                        fontSize = 42.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = (-1.0).sp
                    ),
                    modifier = Modifier.testTag("dashboard_status_title")
                )

                AdWallProtectionSwitch(
                    status = telemetry.status,
                    onToggle = onToggleProtection
                )
            }

            Spacer(modifier = Modifier.height(6.dp))

            Text(
                text = statusSubtitle,
                style = MaterialTheme.typography.bodyLarge.copy(
                    color = AdWallTextSecondary,
                    fontSize = 15.sp
                )
            )

            Spacer(modifier = Modifier.height(16.dp))

            // Minimal Pause / Resume Control
            Box {
                if (telemetry.status == ProtectionStatus.PAUSED) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .testTag("resume_protection_button")
                            .clip(RoundedCornerShape(8.dp))
                            .background(AdWallCardSurfaceElevated)
                            .border(1.dp, AdWallTealBorder, RoundedCornerShape(8.dp))
                            .clickable { onResumeProtection() }
                            .padding(horizontal = 12.dp, vertical = 8.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Default.PlayArrow,
                            contentDescription = "Resume protection",
                            tint = AdWallTextPrimary,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.resume_protection),
                            style = MaterialTheme.typography.labelLarge.copy(
                                color = AdWallTextPrimary
                            )
                        )
                    }
                } else {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .testTag("pause_protection_dropdown_trigger")
                            .clip(RoundedCornerShape(6.dp))
                            .clickable { pauseMenuExpanded = true }
                            .padding(vertical = 4.dp)
                    ) {
                        Text(
                            text = stringResource(R.string.pause_protection),
                            style = MaterialTheme.typography.bodyMedium.copy(
                                color = AdWallTextSecondary,
                                fontWeight = FontWeight.Medium
                            )
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Icon(
                            imageVector = Icons.Default.ArrowDropDown,
                            contentDescription = "Open pause timer menu",
                            tint = AdWallTextSecondary,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                }

                DropdownMenu(
                    expanded = pauseMenuExpanded,
                    onDismissRequest = { pauseMenuExpanded = false },
                    modifier = Modifier
                        .background(AdWallCardSurfaceElevated)
                        .border(1.dp, AdWallNeutralBorder, RoundedCornerShape(8.dp))
                ) {
                    DropdownMenuItem(
                        text = { Text("Pause for 5 minutes", color = AdWallTextPrimary) },
                        onClick = {
                            pauseMenuExpanded = false
                            onPauseProtection(5 * 60, "5 minutes")
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Pause for 15 minutes", color = AdWallTextPrimary) },
                        onClick = {
                            pauseMenuExpanded = false
                            onPauseProtection(15 * 60, "15 minutes")
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Pause for 1 hour", color = AdWallTextPrimary) },
                        onClick = {
                            pauseMenuExpanded = false
                            onPauseProtection(60 * 60, "1 hour")
                        }
                    )
                    HorizontalDivider(color = AdWallNeutralBorder)
                    DropdownMenuItem(
                        text = { Text("Test DNS Query Pulse", color = AdWallTextSecondary) },
                        onClick = {
                            pauseMenuExpanded = false
                            onSimulateLiveQuery()
                        }
                    )
                }
            }
        }

        // Flat Monochrome 1.75dp Pulse Line (Zero glow)
        AdWallPulseHeroCanvas(
            status = telemetry.status,
            waveformPoints = waveformPoints,
            onTapPulse = onSimulateLiveQuery,
            modifier = Modifier.padding(horizontal = 24.dp)
        )

        Spacer(modifier = Modifier.height(16.dp))

        // Flat Setup Checklist Banner Card ("Keep protection running")
        AnimatedVisibility(visible = !telemetry.setupChecklistDismissed) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 24.dp)
                    .testTag("keep_protection_running_card")
                    .clip(RoundedCornerShape(12.dp))
                    .background(AdWallSetupBannerBg)
                    .border(1.dp, AdWallNeutralBorder, RoundedCornerShape(12.dp))
                    .clickable { onOpenSetupSheet() }
                    .padding(horizontal = 16.dp, vertical = 14.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Default.Warning,
                        contentDescription = "Setup checklist status",
                        tint = AdWallTextSecondary,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(14.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(R.string.keep_protection_running),
                            style = MaterialTheme.typography.titleMedium.copy(
                                color = AdWallTextPrimary,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = "${stringResource(R.string.tap_to_finish_setup)} • ${setupHealth.completedCount}/4 ready",
                            style = MaterialTheme.typography.bodySmall.copy(
                                color = AdWallTextSecondary
                            )
                        )
                    }
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                        contentDescription = "Open setup checklist",
                        tint = AdWallTextMuted,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(24.dp))

        // THIS SESSION Header + "All-time stats ›"
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = stringResource(R.string.section_this_session),
                style = MaterialTheme.typography.labelMedium.copy(
                    color = AdWallTextSecondary,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 1.1.sp
                )
            )
            Text(
                text = stringResource(R.string.all_time_stats_link),
                style = MaterialTheme.typography.labelLarge.copy(
                    color = AdWallTextPrimary,
                    fontSize = 13.5.sp,
                    fontWeight = FontWeight.Medium
                ),
                modifier = Modifier
                    .testTag("all_time_stats_link")
                    .clip(RoundedCornerShape(6.dp))
                    .clickable { onNavigateToAnalytics() }
                    .padding(horizontal = 4.dp, vertical = 2.dp)
            )
        }

        Spacer(modifier = Modifier.height(10.dp))

        // THIS SESSION 2-column flat stat blocks
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            FlatMetricStatCard(
                countText = sessionBlocked.toString(),
                labelText = stringResource(R.string.label_blocked),
                isPrimaryBorder = true,
                onClick = onNavigateToQueryLog,
                modifier = Modifier
                    .weight(1f)
                    .testTag("session_blocked_card")
            )
            FlatMetricStatCard(
                countText = sessionQueries.toString(),
                labelText = stringResource(R.string.label_queries),
                isPrimaryBorder = false,
                onClick = onNavigateToQueryLog,
                modifier = Modifier
                    .weight(1f)
                    .testTag("session_queries_card")
            )
        }

        Spacer(modifier = Modifier.height(16.dp))

        // RECENTLY BLOCKED Flat Card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(AdWallCardSurface)
                .border(1.dp, AdWallNeutralBorder, RoundedCornerShape(12.dp))
                .padding(horizontal = 16.dp, vertical = 16.dp)
                .testTag("recently_blocked_card")
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = stringResource(R.string.section_recently_blocked),
                        style = MaterialTheme.typography.labelMedium.copy(
                            color = AdWallTextSecondary,
                            fontWeight = FontWeight.SemiBold,
                            letterSpacing = 1.1.sp
                        )
                    )
                    Text(
                        text = "Simulate query",
                        style = MaterialTheme.typography.labelMedium.copy(
                            color = AdWallTextSecondary
                        ),
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .clickable { onSimulateLiveQuery() }
                            .padding(horizontal = 6.dp, vertical = 2.dp)
                            .testTag("test_live_dns_pulse_button")
                    )
                }

                Spacer(modifier = Modifier.height(12.dp))

                val displayedRecent = recentlyBlocked.distinctBy { it.domain }.take(4)
                if (displayedRecent.isEmpty()) {
                    Text(
                        text = "No blocked domains recorded in this session.",
                        style = MaterialTheme.typography.bodyMedium.copy(color = AdWallTextSecondary),
                        modifier = Modifier.padding(vertical = 6.dp)
                    )
                } else {
                    displayedRecent.forEachIndexed { index, item ->
                        RecentlyBlockedDomainRow(
                            domain = item.domain,
                            onWhitelist = { onWhitelistDomain(item.domain) },
                            onCopy = {
                                copyDomainToClipboard(context, item.domain)
                                onDomainCopied(item.domain)
                            }
                        )
                        if (index < displayedRecent.lastIndex) {
                            HorizontalDivider(
                                color = AdWallNeutralBorder,
                                modifier = Modifier.padding(vertical = 6.dp)
                            )
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(24.dp))

        // ALL-TIME Header + "% blocked"
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = stringResource(R.string.section_all_time),
                style = MaterialTheme.typography.labelMedium.copy(
                    color = AdWallTextSecondary,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 1.1.sp
                )
            )
            Text(
                text = "$blockedPercentage% blocked",
                style = MaterialTheme.typography.labelLarge.copy(
                    color = AdWallTextSecondary,
                    fontSize = 13.5.sp
                ),
                modifier = Modifier.testTag("all_time_percentage_badge")
            )
        }

        Spacer(modifier = Modifier.height(10.dp))

        // ALL-TIME 2-column flat stat blocks
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            FlatMetricStatCard(
                countText = telemetry.allTimeBlocked.toString(),
                labelText = stringResource(R.string.label_blocked),
                isPrimaryBorder = true,
                onClick = onNavigateToAnalytics,
                modifier = Modifier
                    .weight(1f)
                    .testTag("all_time_blocked_card")
            )
            FlatMetricStatCard(
                countText = telemetry.allTimeQueries.toString(),
                labelText = stringResource(R.string.label_queries),
                isPrimaryBorder = false,
                onClick = onNavigateToAnalytics,
                modifier = Modifier
                    .weight(1f)
                    .testTag("all_time_queries_card")
            )
        }
    }

    if (showSetupSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = onDismissSetupSheet,
            sheetState = sheetState,
            containerColor = AdWallCardSurfaceElevated,
            contentColor = AdWallTextPrimary
        ) {
            SetupChecklistSheetContent(
                setupHealth = setupHealth,
                onRequestBatteryExemption = {
                    try {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                            val intent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                            context.startActivity(intent)
                        }
                    } catch (_: Exception) {
                    }
                    onMarkSetupStepCompleted(true, null, null)
                },
                onConfigureAlwaysOnVpn = {
                    try {
                        val intent = Intent(Settings.ACTION_VPN_SETTINGS)
                        context.startActivity(intent)
                    } catch (_: Exception) {
                    }
                    onMarkSetupStepCompleted(null, true, null)
                },
                onDismissBannerPermanently = onDismissSetupBanner,
                onClose = onDismissSetupSheet
            )
        }
    }
}

@Composable
private fun FlatMetricStatCard(
    countText: String,
    labelText: String,
    isPrimaryBorder: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val borderColor = if (isPrimaryBorder) AdWallTealBorder else AdWallNeutralBorder

    Box(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(AdWallCardSurface)
            .border(width = 1.dp, color = borderColor, shape = RoundedCornerShape(12.dp))
            .clickable { onClick() }
            .padding(horizontal = 18.dp, vertical = 16.dp)
    ) {
        Column {
            Text(
                text = countText,
                style = MaterialTheme.typography.displayMedium.copy(
                    fontFamily = SpaceGroteskFontFamily,
                    color = AdWallTextPrimary,
                    fontSize = 32.sp,
                    fontWeight = FontWeight.Bold
                )
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = labelText,
                style = MaterialTheme.typography.bodyMedium.copy(
                    color = AdWallTextSecondary,
                    fontSize = 13.5.sp
                )
            )
        }
    }
}

@Composable
private fun RecentlyBlockedDomainRow(
    domain: String,
    onWhitelist: () -> Unit,
    onCopy: () -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(6.dp)
                .clip(CircleShape)
                .background(AdWallTextPrimary)
        )
        Spacer(modifier = Modifier.width(12.dp))

        Text(
            text = domain,
            style = MaterialTheme.typography.bodyMedium.copy(
                fontFamily = JetBrainsMonoFontFamily,
                color = AdWallTextPrimary,
                fontSize = 13.5.sp
            ),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )

        Spacer(modifier = Modifier.width(6.dp))

        IconButton(
            onClick = onWhitelist,
            modifier = Modifier
                .size(36.dp)
                .testTag("whitelist_recent_$domain")
        ) {
            Box(
                modifier = Modifier
                    .size(19.dp)
                    .clip(CircleShape)
                    .background(AdWallTextSecondary),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Default.Check,
                    contentDescription = "Allow domain $domain",
                    tint = AdWallSwitchThumbDark,
                    modifier = Modifier.size(13.dp)
                )
            }
        }

        IconButton(
            onClick = onCopy,
            modifier = Modifier
                .size(36.dp)
                .testTag("copy_recent_$domain")
        ) {
            Icon(
                imageVector = Icons.Default.ContentCopy,
                contentDescription = "Copy domain $domain",
                tint = AdWallTextSecondary,
                modifier = Modifier.size(16.dp)
            )
        }
    }
}

@Composable
private fun SetupChecklistSheetContent(
    setupHealth: SetupHealthStatus,
    onRequestBatteryExemption: () -> Unit,
    onConfigureAlwaysOnVpn: () -> Unit,
    onDismissBannerPermanently: () -> Unit,
    onClose: () -> Unit
) {
    val context = LocalContext.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 24.dp, vertical = 12.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = Icons.Default.Shield,
                contentDescription = null,
                tint = AdWallTextPrimary,
                modifier = Modifier.size(24.dp)
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column {
                Text(
                    text = "Keep Protection Running",
                    style = MaterialTheme.typography.titleLarge.copy(
                        color = AdWallTextPrimary,
                        fontWeight = FontWeight.Bold
                    )
                )
                Text(
                    text = "Prevent Android from stopping your local DNS shield.",
                    style = MaterialTheme.typography.bodySmall.copy(color = AdWallTextSecondary)
                )
            }
        }

        Spacer(modifier = Modifier.height(18.dp))

        SetupChecklistItem(
            title = "1. Disable Android Private DNS (Required)",
            description = "In Android Settings → Network → Private DNS, select 'Off' or 'Automatic' so DNS queries pass through AdWall.",
            isCompleted = setupHealth.vpnPermissionReady,
            actionLabel = "Network",
            onAction = {
                try {
                    val intent = Intent(Settings.ACTION_WIRELESS_SETTINGS)
                    context.startActivity(intent)
                } catch (_: Exception) {
                }
            }
        )

        Spacer(modifier = Modifier.height(10.dp))

        SetupChecklistItem(
            title = "2. Unrestricted Battery Usage",
            description = "Exempt AdWall from background battery limits.",
            isCompleted = setupHealth.batteryOptimizationIgnored,
            actionLabel = if (setupHealth.batteryOptimizationIgnored) "Ready" else "Allow",
            onAction = onRequestBatteryExemption
        )

        Spacer(modifier = Modifier.height(10.dp))

        SetupChecklistItem(
            title = "3. Always-On VPN",
            description = "Auto-reconnect AdWall when device restarts.",
            isCompleted = setupHealth.alwaysOnConfigured,
            actionLabel = if (setupHealth.alwaysOnConfigured) "Ready" else "Settings",
            onAction = onConfigureAlwaysOnVpn
        )

        Spacer(modifier = Modifier.height(20.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            OutlinedButton(
                onClick = onDismissBannerPermanently,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .testTag("hide_setup_banner_button")
            ) {
                Text("Dismiss Banner", color = AdWallTextSecondary)
            }
            Button(
                onClick = onClose,
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = AdWallTealPrimary,
                    contentColor = AdWallSwitchThumbDark
                ),
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
            ) {
                Text("Done", fontWeight = FontWeight.Bold)
            }
        }

        Spacer(modifier = Modifier.height(20.dp))
    }
}

@Composable
private fun SetupChecklistItem(
    title: String,
    description: String,
    isCompleted: Boolean,
    actionLabel: String,
    onAction: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(AdWallCardSurface)
            .border(
                width = 1.dp,
                color = if (isCompleted) AdWallTealBorder else AdWallNeutralBorder,
                shape = RoundedCornerShape(10.dp)
            )
            .padding(14.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = if (isCompleted) Icons.Default.CheckCircle else Icons.Default.Warning,
            contentDescription = null,
            tint = if (isCompleted) AdWallTextPrimary else AdWallTextSecondary,
            modifier = Modifier.size(20.dp)
        )
        Spacer(modifier = Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium.copy(
                    color = AdWallTextPrimary,
                    fontSize = 14.5.sp
                )
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = description,
                style = MaterialTheme.typography.bodySmall.copy(color = AdWallTextSecondary)
            )
        }
        Spacer(modifier = Modifier.width(10.dp))
        if (!isCompleted) {
            Button(
                onClick = onAction,
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = AdWallTealPrimary,
                    contentColor = AdWallSwitchThumbDark
                )
            ) {
                Text(actionLabel, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
            }
        } else {
            Text(
                text = actionLabel,
                style = MaterialTheme.typography.labelMedium.copy(color = AdWallTextSecondary)
            )
        }
    }
}

fun copyDomainToClipboard(context: Context, domain: String) {
    try {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("Blocked Domain", domain)
        clipboard.setPrimaryClip(clip)
    } catch (_: Exception) {
    }
}
