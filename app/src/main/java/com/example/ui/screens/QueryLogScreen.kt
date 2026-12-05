package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Send
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.CategoryBlockCount
import com.example.data.DnsQueryLogEntity
import com.example.data.DomainBlockCount
import com.example.data.ProtectionTelemetryState
import com.example.ui.LogFilter
import com.example.ui.theme.AdWallCardSurface
import com.example.ui.theme.AdWallCardSurfaceElevated
import com.example.ui.theme.AdWallNeutralBorder
import com.example.ui.theme.AdWallSwitchThumbDark
import com.example.ui.theme.AdWallTealBorder
import com.example.ui.theme.AdWallTealPrimary
import com.example.ui.theme.AdWallTextMuted
import com.example.ui.theme.AdWallTextPrimary
import com.example.ui.theme.AdWallTextSecondary
import com.example.ui.theme.JetBrainsMonoFontFamily
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun QueryLogScreen(
    activeSegment: Int,
    onSegmentChange: (Int) -> Unit,
    logs: List<DnsQueryLogEntity>,
    searchQuery: String,
    activeFilter: LogFilter,
    onSearchQueryChange: (String) -> Unit,
    onFilterChange: (LogFilter) -> Unit,
    onToggleDomainRule: (DnsQueryLogEntity) -> Unit,
    onTestDomainQuery: (String) -> Unit,
    onDomainCopied: (String) -> Unit,
    telemetry: ProtectionTelemetryState,
    sessionBlocked: Int,
    sessionQueries: Int,
    topBlockedDomains: List<DomainBlockCount>,
    categoryBreakdown: List<CategoryBlockCount>,
    onResetSession: () -> Unit,
    onClearAllData: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxSize()
    ) {
        // Minimalist Header + 2-Way Segmented Switcher (Live Queries vs Stats & Trends)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 14.dp)
        ) {
            Text(
                text = "Activity Log",
                style = MaterialTheme.typography.headlineMedium.copy(
                    color = AdWallTextPrimary,
                    fontWeight = FontWeight.Bold
                )
            )
            Spacer(modifier = Modifier.height(12.dp))

            MinimalSegmentedSwitch(
                options = listOf("Live Queries", "Stats & Trends"),
                selectedIndex = activeSegment,
                onSelect = onSegmentChange
            )
        }

        if (activeSegment == 1) {
            AnalyticsScreen(
                telemetry = telemetry,
                sessionBlocked = sessionBlocked,
                sessionQueries = sessionQueries,
                topBlockedDomains = topBlockedDomains,
                categoryBreakdown = categoryBreakdown,
                onResetSession = onResetSession,
                onClearAllData = onClearAllData
            )
        } else {
            LiveQueriesListContent(
                logs = logs,
                searchQuery = searchQuery,
                activeFilter = activeFilter,
                onSearchQueryChange = onSearchQueryChange,
                onFilterChange = onFilterChange,
                onToggleDomainRule = onToggleDomainRule,
                onTestDomainQuery = onTestDomainQuery,
                onDomainCopied = onDomainCopied
            )
        }
    }
}

@Composable
fun MinimalSegmentedSwitch(
    options: List<String>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(AdWallCardSurface)
            .border(1.dp, AdWallNeutralBorder, RoundedCornerShape(10.dp))
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        options.forEachIndexed { idx, label ->
            val isSelected = selectedIndex == idx
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(8.dp))
                    .background(if (isSelected) AdWallTealPrimary else AdWallCardSurface)
                    .clickable { onSelect(idx) }
                    .padding(vertical = 9.dp)
                    .testTag("segment_option_$idx"),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelLarge.copy(
                        color = if (isSelected) AdWallSwitchThumbDark else AdWallTextSecondary,
                        fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                        fontSize = 12.5.sp
                    ),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun LiveQueriesListContent(
    logs: List<DnsQueryLogEntity>,
    searchQuery: String,
    activeFilter: LogFilter,
    onSearchQueryChange: (String) -> Unit,
    onFilterChange: (LogFilter) -> Unit,
    onToggleDomainRule: (DnsQueryLogEntity) -> Unit,
    onTestDomainQuery: (String) -> Unit,
    onDomainCopied: (String) -> Unit
) {
    val context = LocalContext.current
    var testDomainInput by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 24.dp)
    ) {
        // Minimalist Live DNS Probe Row
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = testDomainInput,
                onValueChange = { testDomainInput = it },
                placeholder = {
                    Text(
                        "Test domain (e.g. doubleclick.net)...",
                        color = AdWallTextMuted,
                        fontSize = 13.sp
                    )
                },
                singleLine = true,
                shape = RoundedCornerShape(10.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedContainerColor = AdWallCardSurface,
                    unfocusedContainerColor = AdWallCardSurface,
                    focusedBorderColor = AdWallTealBorder,
                    unfocusedBorderColor = AdWallNeutralBorder,
                    focusedTextColor = AdWallTextPrimary,
                    unfocusedTextColor = AdWallTextPrimary
                ),
                modifier = Modifier
                    .weight(1f)
                    .testTag("dns_probe_input")
            )
            Spacer(modifier = Modifier.width(8.dp))
            Button(
                onClick = {
                    val target = testDomainInput.ifBlank { "firebaselogging.googleapis.com" }
                    onTestDomainQuery(target)
                    testDomainInput = ""
                },
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = AdWallTealPrimary,
                    contentColor = AdWallSwitchThumbDark
                ),
                modifier = Modifier
                    .height(52.dp)
                    .testTag("dns_probe_submit_button")
            ) {
                Icon(
                    imageVector = Icons.Default.Send,
                    contentDescription = "Test DNS query",
                    modifier = Modifier.size(16.dp)
                )
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        // Search input
        OutlinedTextField(
            value = searchQuery,
            onValueChange = onSearchQueryChange,
            leadingIcon = {
                Icon(
                    imageVector = Icons.Default.Search,
                    contentDescription = "Search DNS queries",
                    tint = AdWallTextSecondary,
                    modifier = Modifier.size(18.dp)
                )
            },
            trailingIcon = {
                if (searchQuery.isNotEmpty()) {
                    IconButton(onClick = { onSearchQueryChange("") }) {
                        Icon(
                            imageVector = Icons.Default.Clear,
                            contentDescription = "Clear search",
                            tint = AdWallTextSecondary,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
            },
            placeholder = {
                Text("Filter log by hostname...", color = AdWallTextMuted, fontSize = 13.sp)
            },
            singleLine = true,
            shape = RoundedCornerShape(10.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = AdWallCardSurface,
                unfocusedContainerColor = AdWallCardSurface,
                focusedBorderColor = AdWallTealBorder,
                unfocusedBorderColor = AdWallNeutralBorder,
                focusedTextColor = AdWallTextPrimary,
                unfocusedTextColor = AdWallTextPrimary
            ),
            modifier = Modifier
                .fillMaxWidth()
                .testTag("query_log_search_input")
        )

        Spacer(modifier = Modifier.height(8.dp))

        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            LogFilter.entries.forEach { filter ->
                val selected = activeFilter == filter
                val label = when (filter) {
                    LogFilter.ALL -> "All"
                    LogFilter.BLOCKED -> "Blocked"
                    LogFilter.ALLOWED -> "Allowed"
                }
                FilterChip(
                    selected = selected,
                    onClick = { onFilterChange(filter) },
                    label = { Text(label, fontSize = 12.sp) },
                    shape = RoundedCornerShape(8.dp),
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = AdWallTealPrimary,
                        selectedLabelColor = AdWallSwitchThumbDark,
                        containerColor = AdWallCardSurface,
                        labelColor = AdWallTextSecondary
                    ),
                    modifier = Modifier.testTag("log_filter_${filter.name.lowercase()}")
                )
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .testTag("query_log_list"),
            contentPadding = PaddingValues(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            items(logs, key = { it.id }) { log ->
                QueryLogItemCard(
                    log = log,
                    onToggleRule = { onToggleDomainRule(log) },
                    onCopyDomain = {
                        copyDomainToClipboard(context, log.domain)
                        onDomainCopied(log.domain)
                    }
                )
            }
        }
    }
}

@Composable
private fun QueryLogItemCard(
    log: DnsQueryLogEntity,
    onToggleRule: () -> Unit,
    onCopyDomain: () -> Unit
) {
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }
    val timeText = remember(log.timestamp) { timeFormatter.format(Date(log.timestamp)) }

    val statusDotColor = if (log.isBlocked) AdWallTextPrimary else AdWallTextMuted
    val borderColor = if (log.isBlocked) AdWallTealBorder else AdWallNeutralBorder

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(AdWallCardSurface)
            .border(1.dp, borderColor, RoundedCornerShape(10.dp))
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(6.dp)
                .clip(CircleShape)
                .background(statusDotColor)
        )

        Spacer(modifier = Modifier.width(12.dp))

        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = log.domain,
                style = MaterialTheme.typography.bodyMedium.copy(
                    fontFamily = JetBrainsMonoFontFamily,
                    color = AdWallTextPrimary,
                    fontSize = 13.5.sp,
                    fontWeight = FontWeight.Medium
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = if (log.isBlocked) {
                    "BLOCKED • ${log.category} • $timeText"
                } else {
                    "ALLOWED • ${log.latencyMs}ms • $timeText"
                },
                style = MaterialTheme.typography.bodySmall.copy(
                    color = AdWallTextSecondary,
                    fontSize = 11.sp
                )
            )
        }

        IconButton(
            onClick = onToggleRule,
            modifier = Modifier
                .size(38.dp)
                .testTag("toggle_log_rule_${log.id}")
        ) {
            if (log.isBlocked) {
                Box(
                    modifier = Modifier
                        .size(19.dp)
                        .clip(CircleShape)
                        .background(AdWallTextSecondary),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Default.Check,
                        contentDescription = "Allow ${log.domain}",
                        tint = AdWallSwitchThumbDark,
                        modifier = Modifier.size(13.dp)
                    )
                }
            } else {
                Icon(
                    imageVector = Icons.Default.Block,
                    contentDescription = "Block ${log.domain}",
                    tint = AdWallTextSecondary,
                    modifier = Modifier.size(17.dp)
                )
            }
        }

        IconButton(
            onClick = onCopyDomain,
            modifier = Modifier.size(36.dp)
        ) {
            Icon(
                imageVector = Icons.Default.ContentCopy,
                contentDescription = "Copy ${log.domain}",
                tint = AdWallTextSecondary,
                modifier = Modifier.size(16.dp)
            )
        }
    }
}
