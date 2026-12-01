package com.phishguard.android.handoff

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri

/**
 * Hands clean URLs off explicitly to a non-PhishGuard native browser (e.g. com.android.chrome)
 * so PhishGuard never traps user sessions in a WebView and never loops back into itself.
 */
object BrowserHandoff {
    private val PREFERRED_BROWSERS =
        listOf(
            "com.android.chrome",
            "com.chrome.beta",
            "org.mozilla.firefox",
            "com.brave.browser",
            "com.microsoft.emmx",
            "com.sec.android.app.sbrowser",
        )

    fun resolveTargetBrowserPackage(
        candidatePackages: List<String>,
        selfPackageName: String,
    ): String? {
        val nonSelf =
            candidatePackages
                .map { it.trim() }
                .filter { it.isNotEmpty() && it != selfPackageName }
                .distinct()

        for (preferred in PREFERRED_BROWSERS) {
            if (preferred in nonSelf) {
                return preferred
            }
        }
        return nonSelf.firstOrNull()
    }

    fun openInNativeBrowser(
        context: Context,
        rawUrl: String,
    ): Boolean {
        val uri = Uri.parse(rawUrl)
        val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com"))
        probe.addCategory(Intent.CATEGORY_BROWSABLE)

        val resolved =
            context.packageManager
                .queryIntentActivities(probe, PackageManager.MATCH_ALL)
                .mapNotNull { it.activityInfo?.packageName }

        val targetPkg = resolveTargetBrowserPackage(resolved, context.packageName) ?: return false

        val launch =
            Intent(Intent.ACTION_VIEW, uri).apply {
                addCategory(Intent.CATEGORY_BROWSABLE)
                setPackage(targetPkg)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        context.startActivity(launch)
        return true
    }
}
