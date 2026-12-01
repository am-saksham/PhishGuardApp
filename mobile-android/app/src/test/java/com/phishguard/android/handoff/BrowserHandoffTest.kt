package com.phishguard.android.handoff

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class BrowserHandoffTest {
    @Test
    fun prefersChromeAndExcludesSelfPackageToPreventRedirectLoops() {
        val selected =
            BrowserHandoff.resolveTargetBrowserPackage(
                candidatePackages =
                    listOf(
                        "com.phishguard.android",
                        "org.mozilla.firefox",
                        "com.android.chrome",
                    ),
                selfPackageName = "com.phishguard.android",
            )
        assertEquals("com.android.chrome", selected)
    }

    @Test
    fun returnsNullWhenOnlySelfPackageMatches() {
        val selected =
            BrowserHandoff.resolveTargetBrowserPackage(
                candidatePackages = listOf("com.phishguard.android"),
                selfPackageName = "com.phishguard.android",
            )
        assertNull(selected)
    }

    @Test
    fun fallsBackToInstalledNonSelfBrowser() {
        val selected =
            BrowserHandoff.resolveTargetBrowserPackage(
                candidatePackages = listOf("com.phishguard.android", "com.custom.browser"),
                selfPackageName = "com.phishguard.android",
            )
        assertEquals("com.custom.browser", selected)
    }
}
