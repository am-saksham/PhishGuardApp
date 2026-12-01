package com.phishguard.android.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.Crossfade
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import com.phishguard.android.BuildConfig
import com.phishguard.android.engine.LinkEvaluator
import com.phishguard.android.engine.Tier1Evaluator
import com.phishguard.android.engine.UniFfiTier1Evaluator
import com.phishguard.android.network.Tier2EdgeClient
import com.phishguard.android.vpn.PhishGuardVpnService
import com.phishguard.android.vpn.VpnStateStore

private enum class AppDestination {
    Splash,
    Intro,
    Onboarding,
    Home,
}

class MainActivity : ComponentActivity() {
    private val tier1: Tier1Evaluator by lazy { UniFfiTier1Evaluator() }
    private val edgeClient: Tier2EdgeClient by lazy {
        Tier2EdgeClient(baseUrl = BuildConfig.EDGE_API_BASE_URL, timeoutMs = 300L)
    }
    private val linkEvaluator: LinkEvaluator by lazy {
        LinkEvaluator(tier1 = tier1, tier2 = edgeClient)
    }
    private val uiPrefs by lazy {
        getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val alreadyOnboarded = uiPrefs.getBoolean(KEY_ONBOARDING_DONE, false)

        setContent {
            MaterialTheme {
                val stats by VpnStateStore.state.collectAsState()
                var destination by remember { mutableStateOf(AppDestination.Splash) }

                val vpnPermissionLauncher =
                    rememberLauncherForActivityResult(
                        ActivityResultContracts.StartActivityForResult(),
                    ) { res ->
                        if (res.resultCode == RESULT_OK) {
                            startVpnService()
                        }
                    }

                val notifPermissionLauncher =
                    rememberLauncherForActivityResult(
                        ActivityResultContracts.RequestPermission(),
                    ) { _ ->
                        prepareAndStartVpn { prepIntent ->
                            vpnPermissionLauncher.launch(prepIntent)
                        }
                    }

                val completeOnboarding: () -> Unit = {
                    uiPrefs.edit().putBoolean(KEY_ONBOARDING_DONE, true).apply()
                    destination = AppDestination.Home
                }

                Crossfade(targetState = destination, label = "app_navigation") { screen ->
                    when (screen) {
                        AppDestination.Splash ->
                            SplashScreen(
                                isAlreadyOnboarded = alreadyOnboarded,
                                onTimeout = {
                                    destination =
                                        if (alreadyOnboarded) {
                                            AppDestination.Home
                                        } else {
                                            AppDestination.Intro
                                        }
                                },
                            )

                        AppDestination.Intro ->
                            IntroScreen(
                                onLetsGo = { destination = AppDestination.Onboarding },
                                onSkipToHome = completeOnboarding,
                            )

                        AppDestination.Onboarding ->
                            OnboardingPagerScreen(
                                onOpenDefaultAppsSettings = ::openDefaultLinkSettings,
                                onFinishOnboarding = completeOnboarding,
                            )

                        AppDestination.Home ->
                            HomeDashboardScreen(
                                stats = stats,
                                onToggleVpn = { enable ->
                                    if (!enable) {
                                        val stop =
                                            Intent(this, PhishGuardVpnService::class.java).apply {
                                                action = PhishGuardVpnService.ACTION_STOP
                                            }
                                        startService(stop)
                                    } else if (
                                        Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                                        ContextCompat.checkSelfPermission(
                                            this,
                                            Manifest.permission.POST_NOTIFICATIONS,
                                        ) != PackageManager.PERMISSION_GRANTED
                                    ) {
                                        notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                    } else {
                                        prepareAndStartVpn { prepIntent ->
                                            vpnPermissionLauncher.launch(prepIntent)
                                        }
                                    }
                                },
                                onEvaluateSample = { url -> linkEvaluator.evaluateLink(url) },
                                onSyncDelta = {
                                    val delta = edgeClient.fetchDelta(stats.listVersion)
                                    val applied = tier1.applyPgdlDelta(delta.pgdlBytes)
                                    VpnStateStore.updateListVersion(applied.toVersion)
                                    "Synced v${applied.toVersion} (+${applied.addedCount}/-${applied.removedCount})"
                                },
                                onOpenDefaultAppsSettings = ::openDefaultLinkSettings,
                                onReplayGuide = { destination = AppDestination.Intro },
                            )
                    }
                }
            }
        }
    }

    private fun openDefaultLinkSettings() {
        val intent =
            Intent(
                Settings.ACTION_APP_OPEN_BY_DEFAULT_SETTINGS,
                Uri.parse("package:$packageName"),
            )
        runCatching { startActivity(intent) }
    }

    private fun prepareAndStartVpn(launchPrepare: (Intent) -> Unit) {
        val prepIntent = VpnService.prepare(this)
        if (prepIntent != null) {
            launchPrepare(prepIntent)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val start =
            Intent(this, PhishGuardVpnService::class.java).apply {
                action = PhishGuardVpnService.ACTION_START
            }
        ContextCompat.startForegroundService(this, start)
    }

    companion object {
        private const val PREFS_NAME = "phishguard_ui_prefs"
        private const val KEY_ONBOARDING_DONE = "onboarding_completed"
    }
}
