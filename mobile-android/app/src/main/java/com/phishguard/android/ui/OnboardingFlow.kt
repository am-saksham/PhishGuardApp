package com.phishguard.android.ui

import androidx.compose.foundation.background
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
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shadow
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private data class OnboardingFeatureItem(
    val title: String,
    val description: String,
    val icon: ImageVector,
    val tint: Color,
)

@Composable
fun SplashScreen(
    isAlreadyOnboarded: Boolean,
    onTimeout: () -> Unit,
) {
    LaunchedEffect(isAlreadyOnboarded) {
        delay(if (isAlreadyOnboarded) 550L else 1200L)
        onTimeout()
    }

    Box(
        modifier =
            Modifier
                .fillMaxSize()
                .background(
                    Brush.verticalGradient(
                        colors = listOf(PhishGuardPalette.SplashViolet, PhishGuardPalette.VioletBottom),
                    ),
                ),
        contentAlignment = Alignment.Center,
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            PhishGuardLogoMark(size = 128.dp, pulsing = true)
            Text(
                text = "PhishGuard",
                color = Color.White,
                fontSize = 30.sp,
                fontWeight = FontWeight.Bold,
            )
            Text(
                text = "Zero-Log On-Device Defense",
                color = Color.White.copy(alpha = 0.85f),
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}

@Composable
fun IntroScreen(
    onLetsGo: () -> Unit,
    onSkipToHome: () -> Unit,
) {
    Box(
        modifier =
            Modifier
                .fillMaxSize()
                .background(PhishGuardPalette.BrandGradient)
                .padding(28.dp),
    ) {
        TextButton(
            onClick = onSkipToHome,
            modifier = Modifier.align(Alignment.TopEnd),
        ) {
            Text(
                text = "Skip",
                color = Color.White.copy(alpha = 0.85f),
                fontWeight = FontWeight.SemiBold,
            )
        }

        Column(
            modifier = Modifier.align(Alignment.Center),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            PhishGuardLogoMark(size = 150.dp)
            Spacer(modifier = Modifier.height(42.dp))
            Text(
                text = "Guard your clicks,\nprotect your device.",
                textAlign = TextAlign.Center,
                style =
                    TextStyle(
                        fontSize = 31.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color.White,
                        lineHeight = 40.sp,
                        shadow =
                            Shadow(
                                color = Color.Black.copy(alpha = 0.75f),
                                offset = Offset(3f, 3f),
                                blurRadius = 4f,
                            ),
                    ),
            )
            Spacer(modifier = Modifier.height(18.dp))
            Surface(
                color = Color.White.copy(alpha = 0.14f),
                shape = RoundedCornerShape(999.dp),
            ) {
                Text(
                    text = "< 1 ms On-Device • Zero-Log Edge • DNS Shield",
                    textAlign = TextAlign.Center,
                    color = Color(0xFFE0F2FE),
                    style = MaterialTheme.typography.labelMedium,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 7.dp),
                )
            }
        }

        Row(
            modifier =
                Modifier
                    .align(Alignment.BottomEnd)
                    .clip(RoundedCornerShape(16.dp))
                    .clickable(onClick = onLetsGo)
                    .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = "Let's go",
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
                color = Color.White,
            )
            Icon(
                imageVector = Icons.AutoMirrored.Rounded.ArrowForward,
                contentDescription = "Continue to onboarding",
                tint = Color.White,
            )
        }
    }
}

@Composable
fun OnboardingPagerScreen(
    onOpenDefaultAppsSettings: () -> Unit,
    onFinishOnboarding: () -> Unit,
) {
    val pagerState = rememberPagerState(initialPage = 0, pageCount = { 3 })
    val scope = rememberCoroutineScope()

    HorizontalPager(
        state = pagerState,
        modifier = Modifier.fillMaxSize(),
    ) { page ->
        when (page) {
            0 ->
                OnboardingStepOne(
                    onNext = { scope.launch { pagerState.animateScrollToPage(1) } },
                )

            1 ->
                OnboardingStepTwo(
                    onNext = { scope.launch { pagerState.animateScrollToPage(2) } },
                )

            else ->
                OnboardingStepThree(
                    onSetAsDefault = {
                        onOpenDefaultAppsSettings()
                        onFinishOnboarding()
                    },
                    onContinueDashboard = onFinishOnboarding,
                )
        }
    }
}

@Composable
private fun OnboardingStepOne(onNext: () -> Unit) {
    val items =
        listOf(
            OnboardingFeatureItem(
                title = "Real-time URL Scanning",
                description = "On-device Rust + ONNX scans links in < 1 ms",
                icon = Icons.Rounded.Search,
                tint = Color(0xFFE11D48),
            ),
            OnboardingFeatureItem(
                title = "Phishing Protection",
                description = "Stop malicious sites offline and inside apps",
                icon = Icons.Rounded.Warning,
                tint = Color(0xFFB91C1C),
            ),
            OnboardingFeatureItem(
                title = "Private by Math",
                description = "Zero cleartext URLs ever leave your phone",
                icon = Icons.Rounded.Lock,
                tint = Color(0xFF0F766E),
            ),
            OnboardingFeatureItem(
                title = "Clean Chrome Handoff",
                description = "Safe links launch natively without WebViews",
                icon = Icons.Rounded.CheckCircle,
                tint = Color(0xFF1D4ED8),
            ),
        )

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .background(PhishGuardPalette.CoralHero),
    ) {
        Column(
            modifier =
                Modifier
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 28.dp, vertical = 48.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            HeroHeadline(text = "Security at your\nfingertips")
            Spacer(modifier = Modifier.height(34.dp))
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items.forEachIndexed { index, item ->
                    val shape =
                        when (index) {
                            0 -> RoundedCornerShape(topStart = 17.dp, topEnd = 17.dp)
                            items.lastIndex -> RoundedCornerShape(bottomStart = 17.dp, bottomEnd = 17.dp)
                            else -> RoundedCornerShape(4.dp)
                        }
                    Surface(
                        color = PhishGuardPalette.CoralTray,
                        shape = shape,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Icon(
                                imageVector = item.icon,
                                contentDescription = item.title,
                                tint = item.tint,
                                modifier = Modifier.size(30.dp),
                            )
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = item.title,
                                    fontSize = 16.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = Color(0xFF111827),
                                )
                                Text(
                                    text = item.description,
                                    fontSize = 13.sp,
                                    color = Color(0xFF4B5563),
                                )
                            }
                        }
                    }
                }
            }
        }

        OnboardingTrayFooter(
            currentPage = 0,
            totalPages = 3,
            trayColor = PhishGuardPalette.CoralTray,
            activeDotColor = PhishGuardPalette.CoralHero,
            primaryButtonText = "Let's go",
            onPrimaryClick = onNext,
        )
    }
}

@Composable
private fun OnboardingStepTwo(onNext: () -> Unit) {
    val tiers =
        listOf(
            OnboardingFeatureItem(
                title = "Tier 1 • 90%+ Instant Local",
                description = "100k Tranco Bloom filter + 92k threat prefixes + 306 KB ONNX ML",
                icon = Icons.Rounded.CheckCircle,
                tint = Color(0xFF4338CA),
            ),
            OnboardingFeatureItem(
                title = "Tier 2 • 300 ms Cloud Cap",
                description = "Checks only 4-byte SHA-256 prefixes; degrades cleanly offline",
                icon = Icons.Rounded.Lock,
                tint = Color(0xFF0F766E),
            ),
            OnboardingFeatureItem(
                title = "Tier 3 • Async Sandbox",
                description = "Detonates new suspect links for RDAP age & brand-logo clones",
                icon = Icons.Rounded.Notifications,
                tint = Color(0xFF7C3AED),
            ),
        )

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .background(PhishGuardPalette.IndigoHero),
    ) {
        Column(
            modifier =
                Modifier
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 28.dp, vertical = 48.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            HeroHeadline(text = "Privacy by math,\nnot promises")
            Spacer(modifier = Modifier.height(34.dp))
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                tiers.forEach { tier ->
                    Surface(
                        color = PhishGuardPalette.IndigoTray,
                        shape = RoundedCornerShape(17.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Icon(
                                imageVector = tier.icon,
                                contentDescription = tier.title,
                                tint = tier.tint,
                                modifier = Modifier.size(30.dp),
                            )
                            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                Text(
                                    text = tier.title,
                                    fontSize = 16.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = Color(0xFF111827),
                                )
                                Text(
                                    text = tier.description,
                                    fontSize = 13.sp,
                                    color = Color(0xFF374151),
                                )
                            }
                        }
                    }
                }
            }
        }

        OnboardingTrayFooter(
            currentPage = 1,
            totalPages = 3,
            trayColor = PhishGuardPalette.IndigoTray,
            activeDotColor = PhishGuardPalette.IndigoHero,
            primaryButtonText = "Let's go",
            onPrimaryClick = onNext,
        )
    }
}

@Composable
private fun OnboardingStepThree(
    onSetAsDefault: () -> Unit,
    onContinueDashboard: () -> Unit,
) {
    val steps =
        listOf(
            OnboardingFeatureItem(
                title = "1. Guard SMS & Chat Links",
                description = "Allow PhishGuard to open http/https links before launching Chrome",
                icon = Icons.Rounded.Settings,
                tint = Color(0xFF0369A1),
            ),
            OnboardingFeatureItem(
                title = "2. Enable Local DNS Shield",
                description = "Toggle DNS Shield on the dashboard to block malicious domains in-app",
                icon = Icons.Rounded.CheckCircle,
                tint = Color(0xFF0F766E),
            ),
        )

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .background(PhishGuardPalette.CyanHero),
    ) {
        Column(
            modifier =
                Modifier
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 28.dp, vertical = 48.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            HeroHeadline(text = "Ready to guard\nevery tap")
            Spacer(modifier = Modifier.height(34.dp))
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                steps.forEach { step ->
                    Surface(
                        color = PhishGuardPalette.CyanTray,
                        shape = RoundedCornerShape(17.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Icon(
                                imageVector = step.icon,
                                contentDescription = step.title,
                                tint = step.tint,
                                modifier = Modifier.size(30.dp),
                            )
                            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                Text(
                                    text = step.title,
                                    fontSize = 16.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = Color(0xFF111827),
                                )
                                Text(
                                    text = step.description,
                                    fontSize = 13.sp,
                                    color = Color(0xFF374151),
                                )
                            }
                        }
                    }
                }
            }
        }

        OnboardingTrayFooter(
            currentPage = 2,
            totalPages = 3,
            trayColor = PhishGuardPalette.CyanTray,
            activeDotColor = PhishGuardPalette.CyanHero,
            primaryButtonText = "Set as default",
            onPrimaryClick = onSetAsDefault,
            secondaryText = "Continue to Shield Dashboard",
            onSecondaryClick = onContinueDashboard,
        )
    }
}

@Composable
private fun HeroHeadline(text: String) {
    Text(
        text = text,
        textAlign = TextAlign.Center,
        style =
            TextStyle(
                fontSize = 30.sp,
                fontWeight = FontWeight.Bold,
                color = Color.White,
                lineHeight = 38.sp,
                shadow =
                    Shadow(
                        color = Color.Black.copy(alpha = 0.65f),
                        offset = Offset(3f, 3f),
                        blurRadius = 4f,
                    ),
            ),
    )
}
