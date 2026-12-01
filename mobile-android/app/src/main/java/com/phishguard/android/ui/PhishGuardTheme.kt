package com.phishguard.android.ui

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Shared brand palette and reusable visual components bridging the classic PhishGuard
 * purple/coral/cobalt visual identity with the 4-tier architecture.
 */
object PhishGuardPalette {
    val SplashViolet = Color(0xFF7B74DB)
    val VioletTop = Color(0xFF5D05F4)
    val VioletBottom = Color(0xFF36038E)

    val CoralHero = Color(0xFFFF536A)
    val CoralTray = Color(0xFFFFD1D1)

    val IndigoHero = Color(0xFF352AD6)
    val IndigoTray = Color(0xFFC8C4FD)

    val CyanHero = Color(0xFF47C3DC)
    val CyanTray = Color(0xFFCDF7FF)

    val ActionCobalt = Color(0xFF2A35FF)
    val ShieldTeal = Color(0xFF0F766E)
    val ShieldTealBg = Color(0xFFCCFBF1)
    val SurfaceSoft = Color(0xFFF6F5FB)
    val CardBorder = Color(0xFFE4E1F4)
    val SafeGreen = Color(0xFF15803D)
    val SafeGreenBg = Color(0xFFDCFCE7)
    val DangerRed = Color(0xFFB91C1C)
    val DangerRedBg = Color(0xFFFEE2E2)

    val BrandGradient =
        Brush.linearGradient(
            colors = listOf(VioletTop, VioletBottom),
            start = Offset(0f, 0f),
            end = Offset(600f, 1400f),
        )
}

/** Crisp programmatic vector shield mark so zero raster icon dependencies are required. */
@Composable
fun PhishGuardLogoMark(
    size: Dp,
    modifier: Modifier = Modifier,
    pulsing: Boolean = false,
) {
    val transition = rememberInfiniteTransition(label = "shield_pulse")
    val pulseScale by
        transition.animateFloat(
            initialValue = 0.96f,
            targetValue = 1.06f,
            animationSpec =
                infiniteRepeatable(
                    animation = tween(durationMillis = 850),
                    repeatMode = RepeatMode.Reverse,
                ),
            label = "shield_scale",
        )
    val appliedScale = if (pulsing) pulseScale else 1f

    Canvas(modifier = modifier.size(size).scale(appliedScale)) {
        val w = this.size.width
        val h = this.size.height

        if (pulsing) {
            drawCircle(
                color = Color.White.copy(alpha = 0.16f),
                radius = w * 0.48f,
                center = Offset(w / 2f, h / 2f),
            )
        }

        val shield =
            Path().apply {
                moveTo(w * 0.50f, h * 0.08f)
                lineTo(w * 0.86f, h * 0.22f)
                lineTo(w * 0.86f, h * 0.52f)
                cubicTo(w * 0.86f, h * 0.74f, w * 0.68f, h * 0.88f, w * 0.50f, h * 0.94f)
                cubicTo(w * 0.32f, h * 0.88f, w * 0.14f, h * 0.74f, w * 0.14f, h * 0.52f)
                lineTo(w * 0.14f, h * 0.22f)
                close()
            }

        drawPath(
            path = shield,
            brush =
                Brush.verticalGradient(
                    colors = listOf(Color.White.copy(alpha = 0.28f), Color.White.copy(alpha = 0.12f)),
                ),
        )
        drawPath(
            path = shield,
            color = Color.White,
            style = Stroke(width = w * 0.055f, join = StrokeJoin.Round),
        )

        val check =
            Path().apply {
                moveTo(w * 0.33f, h * 0.53f)
                lineTo(w * 0.46f, h * 0.65f)
                lineTo(w * 0.68f, h * 0.40f)
            }
        drawPath(
            path = check,
            color = Color(0xFF5EEAD4),
            style = Stroke(width = w * 0.075f, cap = StrokeCap.Round, join = StrokeJoin.Round),
        )
    }
}

/** Shared onboarding bottom tray inspired by onboarding_screen1..3.dart. */
@Composable
fun OnboardingTrayFooter(
    currentPage: Int,
    totalPages: Int,
    trayColor: Color,
    activeDotColor: Color,
    primaryButtonText: String,
    onPrimaryClick: () -> Unit,
    secondaryText: String? = null,
    onSecondaryClick: (() -> Unit)? = null,
) {
    Column(
        modifier =
            Modifier
                .fillMaxWidth()
                .background(trayColor)
                .padding(horizontal = 24.dp, vertical = 22.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            repeat(totalPages) { index ->
                Box(
                    modifier =
                        Modifier
                            .size(10.dp)
                            .clip(CircleShape)
                            .background(if (index == currentPage) activeDotColor else Color.Black.copy(alpha = 0.22f)),
                )
            }
        }
        Spacer(modifier = Modifier.height(16.dp))
        Button(
            onClick = onPrimaryClick,
            shape = RoundedCornerShape(23.dp),
            colors =
                ButtonDefaults.buttonColors(
                    containerColor = PhishGuardPalette.ActionCobalt,
                    contentColor = Color.White,
                ),
            contentPadding = PaddingValues(horizontal = 32.dp, vertical = 12.dp),
        ) {
            Text(
                text = primaryButtonText,
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
            )
        }
        if (secondaryText != null && onSecondaryClick != null) {
            TextButton(onClick = onSecondaryClick) {
                Text(
                    text = secondaryText,
                    style = MaterialTheme.typography.labelLarge,
                    color = Color(0xFF1F2937),
                    fontWeight = FontWeight.Medium,
                )
            }
        }
    }
}
