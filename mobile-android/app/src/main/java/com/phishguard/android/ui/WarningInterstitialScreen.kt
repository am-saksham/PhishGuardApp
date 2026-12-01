package com.phishguard.android.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.phishguard.android.engine.RiskBreakdown

@Composable
fun WarningInterstitialScreen(
    breakdown: RiskBreakdown,
    onGoBackToSafety: () -> Unit,
    onConfirmProceedAnyway: (String) -> Unit,
) {
    var showAdvanced by remember { mutableStateOf(false) }
    var showSecondaryConfirmDialog by remember { mutableStateOf(false) }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = Color(0xFF1F0A0A),
    ) {
        Column(
            modifier =
                Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Spacer(modifier = Modifier.height(12.dp))

            Text(
                text = "Phishing Risk Detected",
                style = MaterialTheme.typography.headlineMedium,
                color = Color(0xFFFCA5A5),
                fontWeight = FontWeight.Bold,
            )

            if (breakdown.offlineOnly) {
                Text(
                    text = "Offline verification only — cloud check timed out (300ms)",
                    color = Color(0xFFFDE68A),
                    style = MaterialTheme.typography.labelLarge,
                    modifier =
                        Modifier
                            .background(Color(0xFF78350F), RoundedCornerShape(8.dp))
                            .padding(horizontal = 12.dp, vertical = 6.dp),
                )
            }

            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF2D1212)),
                shape = RoundedCornerShape(17.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = breakdown.verdictLabel,
                        color = Color.White,
                        fontWeight = FontWeight.SemiBold,
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        text = "Host: ${breakdown.decodedHost}",
                        color = Color(0xFFFECACA),
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(
                        text = breakdown.canonicalUrl,
                        color = Color(0xFFD1D5DB),
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }

            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF271717)),
                shape = RoundedCornerShape(17.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "Risk Breakdown",
                        color = Color(0xFFFCA5A5),
                        fontWeight = FontWeight.SemiBold,
                    )
                    breakdown.signals.forEach { signal ->
                        Text(
                            text = "• $signal",
                            color = Color(0xFFE5E7EB),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                    Text(
                        text = breakdown.domainAgeNote,
                        color = Color(0xFF9CA3AF),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }

            Button(
                onClick = onGoBackToSafety,
                shape = RoundedCornerShape(23.dp),
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF0F766E)),
            ) {
                Text("Go Back to Safety", fontWeight = FontWeight.Bold)
            }

            TextButton(
                onClick = { showAdvanced = !showAdvanced },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = if (showAdvanced) "Hide advanced options" else "Advanced details & override",
                    color = Color(0xFF9CA3AF),
                )
            }

            AnimatedVisibility(visible = showAdvanced) {
                OutlinedButton(
                    onClick = { showSecondaryConfirmDialog = true },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "Proceed to unsafe site anyway",
                        color = Color(0xFFFCA5A5),
                    )
                }
            }
        }
    }

    if (showSecondaryConfirmDialog) {
        AlertDialog(
            onDismissRequest = { showSecondaryConfirmDialog = false },
            title = { Text("Confirm Unsafe Navigation") },
            text = {
                Text(
                    "PhishGuard flagged ${breakdown.decodedHost} as dangerous. " +
                        "Passwords, OTPs, or banking details entered on this site may be stolen. " +
                        "Open in your native browser anyway?",
                )
            },
            confirmButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(
                        onClick = {
                            showSecondaryConfirmDialog = false
                            onConfirmProceedAnyway(breakdown.canonicalUrl)
                        },
                    ) {
                        Text("Open Anyway", color = Color(0xFFDC2626))
                    }
                }
            },
            dismissButton = {
                Button(onClick = { showSecondaryConfirmDialog = false }) {
                    Text("Cancel")
                }
            },
        )
    }
}
