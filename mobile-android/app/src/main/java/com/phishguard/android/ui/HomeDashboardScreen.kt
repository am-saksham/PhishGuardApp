package com.phishguard.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.phishguard.android.engine.LinkEvaluationOutcome
import com.phishguard.android.vpn.ShieldStats
import kotlinx.coroutines.launch

@Composable
fun HomeDashboardScreen(
    stats: ShieldStats,
    onToggleVpn: (Boolean) -> Unit,
    onEvaluateSample: suspend (String) -> LinkEvaluationOutcome,
    onSyncDelta: suspend () -> String,
    onOpenDefaultAppsSettings: () -> Unit,
    onReplayGuide: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var testUrl by remember { mutableStateOf("https://en.wikipedia.org/wiki/Phishing") }
    var lastOutcome by remember { mutableStateOf<LinkEvaluationOutcome?>(null) }
    var testOutput by remember { mutableStateOf("Tap Scan to inspect a URL via Tier 1 + Tier 2") }
    var syncStatus by remember { mutableStateOf("Threat list v${stats.listVersion}") }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = PhishGuardPalette.SurfaceSoft,
    ) {
        Column(
            modifier =
                Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState()),
        ) {
            Box(
                modifier =
                    Modifier
                        .fillMaxWidth()
                        .background(
                            brush = PhishGuardPalette.BrandGradient,
                            shape = RoundedCornerShape(bottomStart = 28.dp, bottomEnd = 28.dp),
                        ).padding(horizontal = 20.dp, vertical = 22.dp),
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            PhishGuardLogoMark(size = 38.dp)
                            Column {
                                Text(
                                    text = "PhishGuard",
                                    color = Color.White,
                                    fontSize = 23.sp,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = "4-Tier Offline + DNS Shield",
                                    color = Color.White.copy(alpha = 0.78f),
                                    style = MaterialTheme.typography.labelMedium,
                                )
                            }
                        }

                        TextButton(onClick = onReplayGuide) {
                            Text(
                                text = "Guide",
                                color = Color(0xFFDDD6FE),
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }

                    Text(
                        text =
                            if (stats.vpnActive) {
                                "PhishGuard is running in the background. Click any link across your Android device to test."
                            } else {
                                "Enable DNS Shield below to inspect in-app browsers, or scan any link manually."
                            },
                        color = Color.White.copy(alpha = 0.90f),
                        style = MaterialTheme.typography.bodyMedium,
                    )

                    Card(
                        colors =
                            CardDefaults.cardColors(
                                containerColor =
                                    if (stats.vpnActive) {
                                        PhishGuardPalette.ShieldTealBg
                                    } else {
                                        Color.White
                                    },
                            ),
                        shape = RoundedCornerShape(17.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier =
                                Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp, vertical = 14.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (stats.vpnActive) "DNS Shield Active" else "DNS Shield Paused",
                                    fontWeight = FontWeight.Bold,
                                    color = Color(0xFF111827),
                                    style = MaterialTheme.typography.titleMedium,
                                )
                                Text(
                                    text = stats.lastStatusNote,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = Color(0xFF4B5563),
                                )
                            }
                            Switch(
                                checked = stats.vpnActive,
                                onCheckedChange = onToggleVpn,
                                colors =
                                    SwitchDefaults.colors(
                                        checkedThumbColor = Color.White,
                                        checkedTrackColor = PhishGuardPalette.ShieldTeal,
                                    ),
                            )
                        }
                    }
                }
            }

            Column(
                modifier = Modifier.padding(horizontal = 20.dp, vertical = 18.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    TelemetryStatCard(
                        label = "DNS Queries",
                        value = stats.queriesInspected.toString(),
                        accent = PhishGuardPalette.VioletTop,
                        modifier = Modifier.weight(1f),
                    )
                    TelemetryStatCard(
                        label = "Threats Blocked",
                        value = stats.threatsBlocked.toString(),
                        accent =
                            if (stats.threatsBlocked > 0) {
                                PhishGuardPalette.DangerRed
                            } else {
                                PhishGuardPalette.ShieldTeal
                            },
                        modifier = Modifier.weight(1f),
                    )
                }

                Card(
                    colors = CardDefaults.cardColors(containerColor = Color.White),
                    border = BorderStroke(1.dp, PhishGuardPalette.CardBorder),
                    shape = RoundedCornerShape(17.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(
                            text = "On-Device Protection State",
                            fontWeight = FontWeight.Bold,
                            color = Color(0xFF111827),
                        )
                        Text(
                            text = syncStatus,
                            style = MaterialTheme.typography.labelMedium,
                            color = PhishGuardPalette.VioletBottom,
                            fontWeight = FontWeight.SemiBold,
                        )
                        if (!stats.lastBlockedDomain.isNullOrBlank()) {
                            Surface(
                                color = PhishGuardPalette.DangerRedBg,
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = "Last Blocked: ${stats.lastBlockedDomain}",
                                    color = PhishGuardPalette.DangerRed,
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                )
                            }
                        } else {
                            Text(
                                text = "Local 100k Tranco Bloom + 92k prefix table armed",
                                style = MaterialTheme.typography.bodySmall,
                                color = Color(0xFF6B7280),
                            )
                        }
                    }
                }

                Card(
                    colors = CardDefaults.cardColors(containerColor = Color.White),
                    border = BorderStroke(1.dp, PhishGuardPalette.CardBorder),
                    shape = RoundedCornerShape(17.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            text = "URL Safety Scanner",
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.titleMedium,
                            color = Color(0xFF111827),
                        )

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            AssistChip(
                                onClick = { testUrl = "https://en.wikipedia.org/wiki/Phishing" },
                                label = { Text("Safe") },
                            )
                            AssistChip(
                                onClick = { testUrl = "http://amazon-support-ticket99.cfd/unlock" },
                                label = { Text("Phishing") },
                            )
                            AssistChip(
                                onClick = { testUrl = "http://na-apple12.xyz/" },
                                label = { Text("Feed Hit") },
                            )
                        }

                        OutlinedTextField(
                            value = testUrl,
                            onValueChange = { testUrl = it },
                            label = { Text("URL to test") },
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )

                        Button(
                            onClick = {
                                scope.launch {
                                    val res = onEvaluateSample(testUrl)
                                    lastOutcome = res
                                    testOutput =
                                        when (res) {
                                            is LinkEvaluationOutcome.AllowNativeHandoff -> {
                                                val badge =
                                                    if (res.offlineBadge) " [Offline verification only]" else ""
                                                "The URL is safe — ALLOW (${res.latencyMicros}us)$badge: ${res.reason}"
                                            }

                                            is LinkEvaluationOutcome.DangerInterstitial -> {
                                                "The URL appears to be suspicious! ${res.breakdown.verdictLabel} -> " +
                                                    res.breakdown.signals.joinToString("; ")
                                            }

                                            is LinkEvaluationOutcome.InvalidUrl -> {
                                                "INVALID: ${res.reason}"
                                            }
                                        }
                                }
                            },
                            shape = RoundedCornerShape(23.dp),
                            colors =
                                ButtonDefaults.buttonColors(
                                    containerColor = PhishGuardPalette.ActionCobalt,
                                    contentColor = Color.White,
                                ),
                            contentPadding = PaddingValues(vertical = 12.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Run Tier 1 -> Tier 2 Scan", fontWeight = FontWeight.Bold)
                        }

                        val bannerBg =
                            when (lastOutcome) {
                                is LinkEvaluationOutcome.AllowNativeHandoff -> PhishGuardPalette.SafeGreenBg
                                is LinkEvaluationOutcome.DangerInterstitial -> PhishGuardPalette.DangerRedBg
                                else -> PhishGuardPalette.SurfaceSoft
                            }
                        val bannerFg =
                            when (lastOutcome) {
                                is LinkEvaluationOutcome.AllowNativeHandoff -> PhishGuardPalette.SafeGreen
                                is LinkEvaluationOutcome.DangerInterstitial -> PhishGuardPalette.DangerRed
                                else -> Color(0xFF374151)
                            }
                        Surface(
                            color = bannerBg,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = testOutput,
                                color = bannerFg,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier.padding(12.dp),
                            )
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                syncStatus =
                                    runCatching { onSyncDelta() }
                                        .getOrElse { "Delta sync offline (${it.message})" }
                            }
                        },
                        shape = RoundedCornerShape(23.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Sync Delta", fontWeight = FontWeight.SemiBold)
                    }
                    Button(
                        onClick = onOpenDefaultAppsSettings,
                        shape = RoundedCornerShape(23.dp),
                        colors =
                            ButtonDefaults.buttonColors(
                                containerColor = PhishGuardPalette.VioletBottom,
                                contentColor = Color.White,
                            ),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Set as default", fontWeight = FontWeight.SemiBold)
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))
            }
        }
    }
}

@Composable
private fun TelemetryStatCard(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier,
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Color.White),
        border = BorderStroke(1.dp, PhishGuardPalette.CardBorder),
        shape = RoundedCornerShape(17.dp),
        modifier = modifier,
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = Color(0xFF6B7280),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = value,
                fontSize = 24.sp,
                fontWeight = FontWeight.Bold,
                color = accent,
            )
        }
    }
}
