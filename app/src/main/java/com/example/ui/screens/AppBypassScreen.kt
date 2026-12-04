package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.BypassAppEntity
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

@Composable
fun AppBypassScreen(
    apps: List<BypassAppEntity>,
    searchQuery: String,
    onSearchQueryChange: (String) -> Unit,
    onToggleAppBypass: (BypassAppEntity, Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 24.dp)
    ) {
        OutlinedTextField(
            value = searchQuery,
            onValueChange = onSearchQueryChange,
            leadingIcon = {
                Icon(
                    imageVector = Icons.Default.Search,
                    contentDescription = "Search installed apps",
                    tint = AdWallTextSecondary,
                    modifier = Modifier.size(18.dp)
                )
            },
            trailingIcon = {
                if (searchQuery.isNotEmpty()) {
                    IconButton(onClick = { onSearchQueryChange("") }) {
                        Icon(
                            imageVector = Icons.Default.Clear,
                            contentDescription = "Clear app search",
                            tint = AdWallTextSecondary,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
            },
            placeholder = {
                Text("Search app or package name...", color = AdWallTextMuted, fontSize = 13.sp)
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
                .testTag("app_bypass_search_input")
        )

        Spacer(modifier = Modifier.height(10.dp))

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .testTag("app_bypass_list"),
            contentPadding = PaddingValues(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            items(apps, key = { it.packageName }) { app ->
                BypassAppRowCard(
                    app = app,
                    onToggleBypass = { bypassed -> onToggleAppBypass(app, bypassed) }
                )
            }
        }
    }
}

@Composable
private fun BypassAppRowCard(
    app: BypassAppEntity,
    onToggleBypass: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(AdWallCardSurface)
            .border(
                width = 1.dp,
                color = if (app.isBypassed) AdWallTealBorder else AdWallNeutralBorder,
                shape = RoundedCornerShape(12.dp)
            )
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = app.appName,
                style = MaterialTheme.typography.titleMedium.copy(
                    color = AdWallTextPrimary,
                    fontSize = 14.5.sp
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = app.packageName,
                style = MaterialTheme.typography.bodySmall.copy(
                    fontFamily = JetBrainsMonoFontFamily,
                    color = AdWallTextSecondary,
                    fontSize = 11.sp
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = if (app.isBypassed) "Bypassed (Excludes VPN)" else "Protected by AdWall DNS",
                style = MaterialTheme.typography.labelMedium.copy(
                    color = if (app.isBypassed) AdWallTextPrimary else AdWallTextSecondary,
                    fontSize = 11.sp
                )
            )
        }

        Spacer(modifier = Modifier.width(10.dp))

        Switch(
            checked = app.isBypassed,
            onCheckedChange = onToggleBypass,
            colors = SwitchDefaults.colors(
                checkedThumbColor = AdWallSwitchThumbDark,
                checkedTrackColor = AdWallTealPrimary,
                uncheckedThumbColor = AdWallTextSecondary,
                uncheckedTrackColor = AdWallCardSurfaceElevated
            ),
            modifier = Modifier.testTag("bypass_switch_${app.packageName}")
        )
    }
}
