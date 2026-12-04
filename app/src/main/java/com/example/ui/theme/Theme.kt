package com.example.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable

private val AdWallColorScheme = darkColorScheme(
    primary = AdWallTealPrimary,
    onPrimary = AdWallSwitchThumbDark,
    primaryContainer = AdWallTealBorder,
    onPrimaryContainer = AdWallTextPrimary,
    secondary = AdWallTealGlow,
    onSecondary = AdWallSwitchThumbDark,
    secondaryContainer = AdWallCardSurfaceElevated,
    onSecondaryContainer = AdWallTextPrimary,
    tertiary = AdWallWarningOrange,
    background = AdWallBgBottom,
    onBackground = AdWallTextPrimary,
    surface = AdWallCardSurface,
    onSurface = AdWallTextPrimary,
    surfaceVariant = AdWallCardSurfaceElevated,
    onSurfaceVariant = AdWallTextSecondary,
    outline = AdWallNeutralBorder,
    error = AdWallDangerCoral
)

@Composable
fun MyApplicationTheme(
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = AdWallColorScheme,
        typography = Typography,
        content = content
    )
}
