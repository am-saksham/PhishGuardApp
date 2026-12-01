package com.phishguard.android.ui

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import com.phishguard.android.BuildConfig
import com.phishguard.android.engine.LinkEvaluationOutcome
import com.phishguard.android.engine.LinkEvaluator
import com.phishguard.android.engine.RiskBreakdown
import com.phishguard.android.engine.UniFfiTier1Evaluator
import com.phishguard.android.handoff.BrowserHandoff
import com.phishguard.android.network.Tier2EdgeClient
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/**
 * Interception Path B:
 * SingleTop ACTION_VIEW handler for http/https links (SMS/WhatsApp taps).
 * Evaluates Tier 1 (<15ms) -> Tier 2 (300ms timeout) -> hands safe URLs directly to a non-PhishGuard
 * native browser or renders a high-friction Compose risk interstitial.
 */
class LinkInterceptActivity : ComponentActivity() {
    private val evaluator: LinkEvaluator by lazy {
        LinkEvaluator(
            tier1 = UniFfiTier1Evaluator(),
            tier2 = Tier2EdgeClient(baseUrl = BuildConfig.EDGE_API_BASE_URL, timeoutMs = 300L),
        )
    }

    private var activeEvalJob: Job? = null
    private var uiState by mutableStateOf<InterceptUiState>(InterceptUiState.Checking)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                when (val state = uiState) {
                    is InterceptUiState.Checking -> {
                        Surface(modifier = Modifier.fillMaxSize()) {
                            Box(
                                modifier =
                                    Modifier
                                        .fillMaxSize()
                                        .background(PhishGuardPalette.BrandGradient)
                                        .padding(24.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                Column(
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    PhishGuardLogoMark(size = 86.dp, pulsing = true)
                                    CircularProgressIndicator(color = Color.White)
                                    Spacer(modifier = Modifier.height(4.dp))
                                    Text(
                                        text = "Scanning URL...",
                                        color = Color.White,
                                        style = MaterialTheme.typography.titleLarge,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    Text(
                                        text = "On-device Tier 1 (< 15 ms) • Zero cleartext logged",
                                        color = Color.White.copy(alpha = 0.80f),
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                            }
                        }
                    }

                    is InterceptUiState.Blocked -> {
                        WarningInterstitialScreen(
                            breakdown = state.breakdown,
                            onGoBackToSafety = { finish() },
                            onConfirmProceedAnyway = { targetUrl ->
                                handoffAndFinish(targetUrl, offlineBadge = state.breakdown.offlineOnly)
                            },
                        )
                    }
                }
            }
        }
        handleIncomingIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        // SingleTop keeps the back stack clean across 10+ consecutive taps.
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(incoming: Intent?) {
        val rawUrl = incoming?.dataString
        if (rawUrl.isNullOrBlank()) {
            finish()
            return
        }

        activeEvalJob?.cancel()
        uiState = InterceptUiState.Checking

        activeEvalJob =
            lifecycleScope.launch {
                when (val outcome = evaluator.evaluateLink(rawUrl)) {
                    is LinkEvaluationOutcome.AllowNativeHandoff -> {
                        handoffAndFinish(outcome.targetUrl, outcome.offlineBadge)
                    }

                    is LinkEvaluationOutcome.DangerInterstitial -> {
                        uiState = InterceptUiState.Blocked(outcome.breakdown)
                    }

                    is LinkEvaluationOutcome.InvalidUrl -> {
                        Toast
                            .makeText(
                                this@LinkInterceptActivity,
                                "Unsupported link format",
                                Toast.LENGTH_SHORT,
                            ).show()
                        finish()
                    }
                }
            }
    }

    private fun handoffAndFinish(
        targetUrl: String,
        offlineBadge: Boolean,
    ) {
        if (offlineBadge) {
            Toast
                .makeText(
                    this,
                    "Offline verification only",
                    Toast.LENGTH_SHORT,
                ).show()
        }
        val launched = BrowserHandoff.openInNativeBrowser(this, targetUrl)
        if (!launched) {
            Toast
                .makeText(
                    this,
                    "No external browser found to open link",
                    Toast.LENGTH_SHORT,
                ).show()
        }
        finish()
    }

    override fun onDestroy() {
        activeEvalJob?.cancel()
        super.onDestroy()
    }
}

private sealed interface InterceptUiState {
    data object Checking : InterceptUiState

    data class Blocked(
        val breakdown: RiskBreakdown,
    ) : InterceptUiState
}
