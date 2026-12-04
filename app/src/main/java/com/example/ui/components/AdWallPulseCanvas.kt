package com.example.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.example.data.ProtectionStatus
import com.example.ui.theme.AdWallCardSurfaceElevated
import com.example.ui.theme.AdWallNeutralBorder
import com.example.ui.theme.AdWallSwitchThumbDark
import com.example.ui.theme.AdWallTealBorder
import com.example.ui.theme.AdWallTealPrimary
import com.example.ui.theme.AdWallTextMuted
import com.example.ui.theme.AdWallTextSecondary

/**
 * Ultra-minimal flat monochrome pill switch with zero outer glow.
 */
@Composable
fun AdWallProtectionSwitch(
    status: ProtectionStatus,
    onToggle: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val isActive = status == ProtectionStatus.PROTECTED
    val isPaused = status == ProtectionStatus.PAUSED

    val trackColor = when {
        isActive -> AdWallTealPrimary
        isPaused -> AdWallTextSecondary
        else -> AdWallCardSurfaceElevated
    }

    val borderColor = when {
        isActive -> AdWallTealPrimary
        isPaused -> AdWallTealBorder
        else -> AdWallNeutralBorder
    }

    Box(
        modifier = modifier
            .testTag("protection_master_switch")
            .semantics {
                contentDescription = if (isActive) "Disable AdWall protection" else "Enable AdWall protection"
                role = Role.Switch
            }
            .size(width = 68.dp, height = 38.dp)
            .clip(RoundedCornerShape(19.dp))
            .background(trackColor)
            .border(
                width = 1.dp,
                color = borderColor,
                shape = RoundedCornerShape(19.dp)
            )
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null
            ) {
                onToggle(!isActive)
            }
            .padding(horizontal = 4.dp),
        contentAlignment = if (isActive || isPaused) Alignment.CenterEnd else Alignment.CenterStart
    ) {
        Box(
            modifier = Modifier
                .size(28.dp)
                .clip(CircleShape)
                .background(if (isActive || isPaused) AdWallSwitchThumbDark else AdWallTextMuted)
        )
    }
}

/**
 * Ultra-minimal monochrome flat pulse waveform with zero radial glow, zero halo blur,
 * a subtle 1dp horizontal reference hairline, and a crisp 1.75dp telemetry line.
 */
@Composable
fun AdWallPulseHeroCanvas(
    status: ProtectionStatus,
    waveformPoints: List<Float>,
    onTapPulse: () -> Unit,
    modifier: Modifier = Modifier
) {
    val lineColor = when (status) {
        ProtectionStatus.PROTECTED -> AdWallTealPrimary
        ProtectionStatus.PAUSED -> AdWallTextSecondary
        ProtectionStatus.UNPROTECTED -> AdWallTextMuted
    }

    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .height(150.dp)
            .testTag("pulse_hero_canvas")
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onClick = onTapPulse
            )
    ) {
        val w = size.width
        val h = size.height
        val baselineY = h * 0.72f
        val endDotX = w * 0.94f

        // Crisp 1dp structural horizontal grid hairlines (zero glow)
        drawLine(
            color = AdWallNeutralBorder,
            start = Offset(0f, h * 0.25f),
            end = Offset(w, h * 0.25f),
            strokeWidth = 1.dp.toPx()
        )
        drawLine(
            color = AdWallNeutralBorder,
            start = Offset(0f, baselineY),
            end = Offset(w, baselineY),
            strokeWidth = 1.dp.toPx()
        )

        val linePath = Path()
        val peakBoost = if (status == ProtectionStatus.UNPROTECTED) 0.12f else 1.0f
        val latestPeak = (waveformPoints.maxOrNull() ?: 0.95f).coerceIn(0.60f, 1.0f) * peakBoost

        val keyPoints = listOf(
            Offset(0.00f * w, baselineY),
            Offset(0.03f * w, baselineY - h * 0.10f * peakBoost),
            Offset(0.06f * w, baselineY),
            Offset(0.68f * w, baselineY),
            Offset(0.73f * w, baselineY - h * 0.16f * peakBoost),
            Offset(0.78f * w, baselineY),
            Offset(0.81f * w, baselineY - h * 0.04f * peakBoost),
            Offset(0.86f * w, baselineY - h * 0.56f * latestPeak),
            Offset(0.91f * w, baselineY),
            Offset(endDotX, baselineY)
        )

        linePath.moveTo(keyPoints.first().x, keyPoints.first().y)
        for (i in 0 until keyPoints.size - 1) {
            val current = keyPoints[i]
            val next = keyPoints[i + 1]
            val controlX1 = current.x + (next.x - current.x) * 0.45f
            val controlX2 = current.x + (next.x - current.x) * 0.55f
            linePath.cubicTo(
                controlX1, current.y,
                controlX2, next.y,
                next.x, next.y
            )
        }

        // Single flat precision 1.75dp stroke (no blur/glow layer)
        drawPath(
            path = linePath,
            color = lineColor,
            style = Stroke(
                width = 1.75.dp.toPx(),
                cap = StrokeCap.Round,
                join = StrokeJoin.Round
            )
        )

        // Flat solid monochrome endpoint dot with crisp 1.5dp ring
        val endPoint = Offset(endDotX, baselineY)
        drawCircle(
            color = AdWallSwitchThumbDark,
            radius = 6.dp.toPx(),
            center = endPoint
        )
        drawCircle(
            color = lineColor,
            radius = 4.dp.toPx(),
            center = endPoint
        )
    }
}
