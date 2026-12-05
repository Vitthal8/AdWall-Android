package com.example.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.CategoryBlockCount
import com.example.data.DomainBlockCount
import com.example.data.ProtectionTelemetryState
import com.example.ui.theme.AdWallCardSurface
import com.example.ui.theme.AdWallCardSurfaceElevated
import com.example.ui.theme.AdWallNeutralBorder
import com.example.ui.theme.AdWallTealBorder
import com.example.ui.theme.AdWallTealPrimary
import com.example.ui.theme.AdWallTextMuted
import com.example.ui.theme.AdWallTextPrimary
import com.example.ui.theme.AdWallTextSecondary
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.SpaceGroteskFontFamily

@Composable
fun AnalyticsScreen(
    telemetry: ProtectionTelemetryState,
    sessionBlocked: Int,
    sessionQueries: Int,
    topBlockedDomains: List<DomainBlockCount>,
    categoryBreakdown: List<CategoryBlockCount>,
    onResetSession: () -> Unit,
    onClearAllData: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val scrollState = rememberScrollState()
    val blockedPct = remember(telemetry.allTimeBlocked, telemetry.allTimeQueries) {
        if (telemetry.allTimeQueries <= 0) 0
        else ((telemetry.allTimeBlocked.toDouble() / telemetry.allTimeQueries.toDouble()) * 100.0).toInt()
    }

    val dailyTrendSamples = remember(telemetry.allTimeBlocked) {
        listOf(
            "Mon" to 0,
            "Tue" to 0,
            "Wed" to 0,
            "Thu" to 0,
            "Fri" to 0,
            "Sat" to 0,
            "Today" to telemetry.allTimeBlocked.coerceAtLeast(0)
        )
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(horizontal = 24.dp, vertical = 4.dp)
    ) {
        // Minimal Monochrome KPI Trio
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            AnalyticsKpiCard(
                value = telemetry.allTimeBlocked.toString(),
                label = "Blocked",
                borderColor = AdWallTealBorder,
                modifier = Modifier.weight(1f)
            )
            AnalyticsKpiCard(
                value = telemetry.allTimeQueries.toString(),
                label = "Queries",
                borderColor = AdWallNeutralBorder,
                modifier = Modifier.weight(1f)
            )
            AnalyticsKpiCard(
                value = "$blockedPct%",
                label = "Ratio",
                borderColor = AdWallNeutralBorder,
                modifier = Modifier.weight(0.8f)
            )
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Flat Monochrome 7-Day Bar Chart
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .background(AdWallCardSurface)
                .border(1.dp, AdWallNeutralBorder, RoundedCornerShape(12.dp))
                .padding(16.dp)
                .testTag("analytics_7day_chart_card")
        ) {
            Column {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "7-DAY BLOCKING ACTIVITY",
                        style = MaterialTheme.typography.labelMedium.copy(
                            color = AdWallTextSecondary,
                            fontWeight = FontWeight.SemiBold,
                            letterSpacing = 1.0.sp
                        )
                    )
                    Text(
                        text = "Real-time telemetry",
                        style = MaterialTheme.typography.bodySmall.copy(color = AdWallTextSecondary)
                    )
                }

                Spacer(modifier = Modifier.height(16.dp))

                val maxCount = (dailyTrendSamples.maxOfOrNull { it.second } ?: 1).coerceAtLeast(1)

                Canvas(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(125.dp)
                ) {
                    val barCount = dailyTrendSamples.size
                    val slotWidth = size.width / barCount
                    val barWidth = (slotWidth * 0.42f).coerceAtMost(26.dp.toPx())

                    dailyTrendSamples.forEachIndexed { index, (_, count) ->
                        val ratio = if (count == 0) 0.04f else (count.toFloat() / maxCount.toFloat()).coerceIn(0.12f, 1f)
                        val barHeight = size.height * ratio
                        val x = index * slotWidth + (slotWidth - barWidth) / 2f
                        val y = size.height - barHeight

                        drawRoundRect(
                            color = AdWallCardSurfaceElevated,
                            topLeft = Offset(x, 0f),
                            size = Size(barWidth, size.height),
                            cornerRadius = CornerRadius(4.dp.toPx(), 4.dp.toPx())
                        )

                        drawRoundRect(
                            color = if (count > 0) AdWallTealPrimary else AdWallNeutralBorder,
                            topLeft = Offset(x, y),
                            size = Size(barWidth, barHeight),
                            cornerRadius = CornerRadius(4.dp.toPx(), 4.dp.toPx())
                        )
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceAround
                ) {
                    dailyTrendSamples.forEach { (dayLabel, count) ->
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text(
                                text = count.toString(),
                                style = MaterialTheme.typography.labelMedium.copy(
                                    color = AdWallTextPrimary,
                                    fontSize = 11.sp
                                )
                            )
                            Text(
                                text = dayLabel,
                                style = MaterialTheme.typography.bodySmall.copy(
                                    color = AdWallTextSecondary,
                                    fontSize = 11.sp
                                )
                            )
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Top Blocked Domains Leaderboard
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .background(AdWallCardSurface)
                .border(1.dp, AdWallNeutralBorder, RoundedCornerShape(12.dp))
                .padding(16.dp)
                .testTag("top_blocked_domains_card")
        ) {
            Column {
                Text(
                    text = "TOP BLOCKED DOMAINS",
                    style = MaterialTheme.typography.labelMedium.copy(
                        color = AdWallTextSecondary,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = 1.0.sp
                    )
                )
                Spacer(modifier = Modifier.height(12.dp))

                if (topBlockedDomains.isEmpty()) {
                    Text(
                        text = "No blocked domains logged yet. Browse apps or websites while Shield is Protected.",
                        style = MaterialTheme.typography.bodySmall.copy(color = AdWallTextSecondary)
                    )
                } else {
                    val maxDomainHits = (topBlockedDomains.maxOfOrNull { it.blockCount } ?: 1).coerceAtLeast(1)

                    topBlockedDomains.forEachIndexed { idx, item ->
                        val progress = (item.blockCount.toFloat() / maxDomainHits.toFloat()).coerceIn(0.08f, 1f)
                        Column(modifier = Modifier.fillMaxWidth()) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = item.domain,
                                    style = MaterialTheme.typography.bodyMedium.copy(
                                        fontFamily = JetBrainsMonoFontFamily,
                                        color = AdWallTextPrimary,
                                        fontSize = 13.sp
                                    ),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = "${item.blockCount}",
                                    style = MaterialTheme.typography.labelMedium.copy(
                                        color = AdWallTextSecondary
                                    )
                                )
                            }
                            Spacer(modifier = Modifier.height(5.dp))
                            LinearProgressIndicator(
                                progress = { progress },
                                color = AdWallTealPrimary,
                                trackColor = AdWallCardSurfaceElevated,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(4.dp)
                                    .clip(RoundedCornerShape(2.dp))
                            )
                        }
                        if (idx < topBlockedDomains.lastIndex) {
                            Spacer(modifier = Modifier.height(12.dp))
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Category Breakdown
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .background(AdWallCardSurface)
                .border(1.dp, AdWallNeutralBorder, RoundedCornerShape(12.dp))
                .padding(16.dp)
        ) {
            Column {
                Text(
                    text = "CATEGORIES",
                    style = MaterialTheme.typography.labelMedium.copy(
                        color = AdWallTextSecondary,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = 1.0.sp
                    )
                )
                Spacer(modifier = Modifier.height(10.dp))

                if (categoryBreakdown.isEmpty()) {
                    Text(
                        text = "No category breakdowns recorded yet.",
                        style = MaterialTheme.typography.bodySmall.copy(color = AdWallTextSecondary)
                    )
                } else {
                    val totalCategoryHits = categoryBreakdown.sumOf { it.blockCount }.coerceAtLeast(1)
                    categoryBreakdown.forEach { cat ->
                        val share = ((cat.blockCount.toFloat() / totalCategoryHits.toFloat()) * 100).toInt()
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 5.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Box(
                                    modifier = Modifier
                                        .size(6.dp)
                                        .clip(CircleShape)
                                        .background(AdWallTextPrimary)
                                )
                                Spacer(modifier = Modifier.width(10.dp))
                                Text(
                                    text = cat.category,
                                    style = MaterialTheme.typography.bodyMedium.copy(color = AdWallTextPrimary)
                                )
                            }
                            Text(
                                text = "${cat.blockCount} ($share%)",
                                style = MaterialTheme.typography.bodySmall.copy(color = AdWallTextSecondary)
                            )
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedButton(
                onClick = onResetSession,
                shape = RoundedCornerShape(8.dp),
                modifier = Modifier
                    .weight(1f)
                    .testTag("reset_session_stats_button")
            ) {
                Icon(
                    imageVector = Icons.Default.Refresh,
                    contentDescription = "Reset session stats",
                    tint = AdWallTextPrimary,
                    modifier = Modifier.size(14.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("Reset Session", color = AdWallTextPrimary, fontSize = 12.sp)
            }

            OutlinedButton(
                onClick = onClearAllData,
                shape = RoundedCornerShape(8.dp),
                modifier = Modifier
                    .weight(1f)
                    .testTag("clear_all_stats_button")
            ) {
                Icon(
                    imageVector = Icons.Default.Delete,
                    contentDescription = "Clear all logs and stats",
                    tint = AdWallTextPrimary,
                    modifier = Modifier.size(14.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("Clear All Data", color = AdWallTextPrimary, fontSize = 12.sp)
            }
        }

        Spacer(modifier = Modifier.height(24.dp))
    }
}

@Composable
private fun AnalyticsKpiCard(
    value: String,
    label: String,
    borderColor: androidx.compose.ui.graphics.Color,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(AdWallCardSurface)
            .border(1.dp, borderColor, RoundedCornerShape(12.dp))
            .padding(horizontal = 14.dp, vertical = 14.dp)
    ) {
        Column {
            Text(
                text = value,
                style = MaterialTheme.typography.headlineMedium.copy(
                    fontFamily = SpaceGroteskFontFamily,
                    color = AdWallTextPrimary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 22.sp
                )
            )
            Spacer(modifier = Modifier.height(3.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.bodySmall.copy(
                    color = AdWallTextSecondary,
                    fontSize = 12.sp
                )
            )
        }
    }
}
