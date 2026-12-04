package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.BlocklistPackEntity
import com.example.data.BypassAppEntity
import com.example.data.CustomDomainRuleEntity
import com.example.data.RuleType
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
import java.text.NumberFormat
import java.util.Locale

@Composable
fun RulesAndListsScreen(
    activeSegment: Int,
    onSegmentChange: (Int) -> Unit,
    blocklistPacks: List<BlocklistPackEntity>,
    customRules: List<CustomDomainRuleEntity>,
    bypassApps: List<BypassAppEntity>,
    appSearchQuery: String,
    onAppSearchQueryChange: (String) -> Unit,
    onTogglePack: (BlocklistPackEntity, Boolean) -> Unit,
    onAddCustomRule: (String, Boolean, String) -> Unit,
    onDeleteCustomRule: (String) -> Unit,
    onToggleAppBypass: (BypassAppEntity, Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    var domainInput by remember { mutableStateOf("") }
    var noteInput by remember { mutableStateOf("") }

    val totalActiveDomains = remember(blocklistPacks) {
        val sum = blocklistPacks.filter { it.isEnabled }.sumOf { it.domainCount }
        NumberFormat.getNumberInstance(Locale.US).format(sum)
    }

    val allowRules = remember(customRules) {
        customRules.filter { it.ruleType.equals(RuleType.ALLOW.name, ignoreCase = true) }
    }
    val denyRules = remember(customRules) {
        customRules.filter { it.ruleType.equals(RuleType.DENY.name, ignoreCase = true) }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
    ) {
        // Minimal Header + 4-Way Segmented Bar (Lists, Allow, Deny, App Bypass)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 14.dp)
        ) {
            Text(
                text = "Rules & Apps",
                style = MaterialTheme.typography.headlineMedium.copy(
                    color = AdWallTextPrimary,
                    fontWeight = FontWeight.Bold
                )
            )
            Text(
                text = "$totalActiveDomains active rules • ${bypassApps.count { it.isBypassed }} apps bypassed",
                style = MaterialTheme.typography.bodySmall.copy(color = AdWallTextSecondary)
            )
            Spacer(modifier = Modifier.height(12.dp))

            MinimalSegmentedSwitch(
                options = listOf(
                    "Lists (${blocklistPacks.count { it.isEnabled }})",
                    "Allow (${allowRules.size})",
                    "Deny (${denyRules.size})",
                    "Apps"
                ),
                selectedIndex = activeSegment,
                onSelect = onSegmentChange
            )
        }

        when (activeSegment) {
            0 -> {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = 24.dp)
                        .testTag("curated_blocklists_list"),
                    contentPadding = PaddingValues(bottom = 24.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    items(blocklistPacks, key = { it.id }) { pack ->
                        BlocklistPackCard(
                            pack = pack,
                            onToggle = { enabled -> onTogglePack(pack, enabled) }
                        )
                    }
                }
            }

            1, 2 -> {
                val isAllowMode = activeSegment == 1
                val displayedRules = if (isAllowMode) allowRules else denyRules

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = 24.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(AdWallCardSurface)
                            .border(1.dp, AdWallNeutralBorder, RoundedCornerShape(12.dp))
                            .padding(14.dp)
                    ) {
                        Column {
                            Text(
                                text = if (isAllowMode) "ALLOWLIST DOMAIN (BYPASS)" else "DENYLIST DOMAIN (SINKHOLE)",
                                style = MaterialTheme.typography.labelMedium.copy(
                                    color = AdWallTextSecondary,
                                    fontWeight = FontWeight.SemiBold,
                                    letterSpacing = 0.8.sp
                                )
                            )
                            Spacer(modifier = Modifier.height(8.dp))
                            OutlinedTextField(
                                value = domainInput,
                                onValueChange = { domainInput = it },
                                placeholder = {
                                    Text(
                                        if (isAllowMode) "e.g. firebaselogging.googleapis.com" else "e.g. ads.example.com",
                                        color = AdWallTextMuted,
                                        fontSize = 13.sp
                                    )
                                },
                                singleLine = true,
                                shape = RoundedCornerShape(8.dp),
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedBorderColor = AdWallTealBorder,
                                    unfocusedBorderColor = AdWallNeutralBorder,
                                    focusedTextColor = AdWallTextPrimary,
                                    unfocusedTextColor = AdWallTextPrimary
                                ),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("custom_rule_domain_input")
                            )
                            Spacer(modifier = Modifier.height(8.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                OutlinedTextField(
                                    value = noteInput,
                                    onValueChange = { noteInput = it },
                                    placeholder = {
                                        Text("Optional note...", color = AdWallTextMuted, fontSize = 13.sp)
                                    },
                                    singleLine = true,
                                    shape = RoundedCornerShape(8.dp),
                                    colors = OutlinedTextFieldDefaults.colors(
                                        focusedBorderColor = AdWallTealBorder,
                                        unfocusedBorderColor = AdWallNeutralBorder,
                                        focusedTextColor = AdWallTextPrimary,
                                        unfocusedTextColor = AdWallTextPrimary
                                    ),
                                    modifier = Modifier.weight(1f)
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Button(
                                    onClick = {
                                        onAddCustomRule(domainInput, isAllowMode, noteInput)
                                        domainInput = ""
                                        noteInput = ""
                                    },
                                    shape = RoundedCornerShape(8.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = AdWallTealPrimary,
                                        contentColor = AdWallSwitchThumbDark
                                    ),
                                    modifier = Modifier
                                        .height(52.dp)
                                        .testTag("add_custom_rule_button")
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Add,
                                        contentDescription = "Add rule",
                                        modifier = Modifier.size(16.dp)
                                    )
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text(if (isAllowMode) "Allow" else "Block", fontWeight = FontWeight.Bold)
                                }
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(12.dp))

                    if (displayedRules.isEmpty()) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(AdWallCardSurface)
                                .border(1.dp, AdWallNeutralBorder, RoundedCornerShape(12.dp))
                                .padding(20.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = if (isAllowMode) {
                                    "No custom Allowlist domains yet. Tap ✓ next to any blocked domain to whitelist it."
                                } else {
                                    "No custom Denylist domains yet. Add a hostname above to block it."
                                },
                                style = MaterialTheme.typography.bodySmall.copy(color = AdWallTextSecondary)
                            )
                        }
                    } else {
                        LazyColumn(
                            modifier = Modifier
                                .fillMaxSize()
                                .testTag("custom_rules_list"),
                            contentPadding = PaddingValues(bottom = 24.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            items(displayedRules, key = { it.id }) { rule ->
                                CustomRuleItemCard(
                                    rule = rule,
                                    onDelete = { onDeleteCustomRule(rule.domain) }
                                )
                            }
                        }
                    }
                }
            }

            else -> {
                AppBypassScreen(
                    apps = bypassApps,
                    searchQuery = appSearchQuery,
                    onSearchQueryChange = onAppSearchQueryChange,
                    onToggleAppBypass = onToggleAppBypass
                )
            }
        }
    }
}

@Composable
private fun BlocklistPackCard(
    pack: BlocklistPackEntity,
    onToggle: (Boolean) -> Unit
) {
    val formattedCount = remember(pack.domainCount) {
        NumberFormat.getNumberInstance(Locale.US).format(pack.domainCount)
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(AdWallCardSurface)
            .border(
                width = 1.dp,
                color = if (pack.isEnabled) AdWallTealBorder else AdWallNeutralBorder,
                shape = RoundedCornerShape(12.dp)
            )
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = pack.title,
                style = MaterialTheme.typography.titleMedium.copy(
                    color = AdWallTextPrimary,
                    fontSize = 15.sp
                )
            )
            Spacer(modifier = Modifier.height(3.dp))
            Text(
                text = pack.description,
                style = MaterialTheme.typography.bodySmall.copy(color = AdWallTextSecondary)
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "$formattedCount domains • ${pack.category}",
                style = MaterialTheme.typography.labelMedium.copy(
                    color = if (pack.isEnabled) AdWallTextPrimary else AdWallTextMuted
                )
            )
        }

        Spacer(modifier = Modifier.width(12.dp))

        Switch(
            checked = pack.isEnabled,
            onCheckedChange = onToggle,
            colors = SwitchDefaults.colors(
                checkedThumbColor = AdWallSwitchThumbDark,
                checkedTrackColor = AdWallTealPrimary,
                uncheckedThumbColor = AdWallTextSecondary,
                uncheckedTrackColor = AdWallCardSurfaceElevated
            ),
            modifier = Modifier.testTag("pack_switch_${pack.id}")
        )
    }
}

@Composable
private fun CustomRuleItemCard(
    rule: CustomDomainRuleEntity,
    onDelete: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(AdWallCardSurface)
            .border(1.dp, AdWallNeutralBorder, RoundedCornerShape(10.dp))
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(6.dp)
                .clip(CircleShape)
                .background(AdWallTextPrimary)
        )
        Spacer(modifier = Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = rule.domain,
                style = MaterialTheme.typography.bodyMedium.copy(
                    fontFamily = JetBrainsMonoFontFamily,
                    color = AdWallTextPrimary,
                    fontWeight = FontWeight.Medium
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (rule.note.isNotBlank()) {
                Text(
                    text = rule.note,
                    style = MaterialTheme.typography.bodySmall.copy(color = AdWallTextSecondary)
                )
            }
        }
        IconButton(
            onClick = onDelete,
            modifier = Modifier.testTag("delete_rule_${rule.domain}")
        ) {
            Icon(
                imageVector = Icons.Default.Delete,
                contentDescription = "Delete rule for ${rule.domain}",
                tint = AdWallTextSecondary,
                modifier = Modifier.size(18.dp)
            )
        }
    }
}
