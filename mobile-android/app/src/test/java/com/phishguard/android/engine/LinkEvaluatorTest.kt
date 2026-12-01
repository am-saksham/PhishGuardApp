package com.phishguard.android.engine

import com.phishguard.android.network.Tier2EdgeClient
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.TimeUnit

class LinkEvaluatorTest {
    private lateinit var server: MockWebServer

    @Before
    fun setup() {
        server = MockWebServer()
        server.start()
    }

    @After
    fun teardown() {
        server.shutdown()
    }

    @Test
    fun cleanTier1AllowResolvesWithZeroEdgeCalls() =
        runTest {
            val fakeTier1 = FakeTier1Evaluator()
            val edge = Tier2EdgeClient(baseUrl = server.url("/").toString(), timeoutMs = 300L)
            val evaluator = LinkEvaluator(fakeTier1, edge)

            val res = evaluator.evaluateLink("https://www.amazon.in/dp/B09G9BL5CP")
            assertTrue(res is LinkEvaluationOutcome.AllowNativeHandoff)
            val allow = res as LinkEvaluationOutcome.AllowNativeHandoff
            assertFalse(allow.offlineBadge)
            assertEquals(0, server.requestCount)
        }

    @Test
    fun tier2TimeoutFallsBackToOfflineSafeVerdictWithoutFalsePositive() =
        runTest {
            // Simulate a 4-byte prefix collision on a benign site when mobile data stalls (>300ms)
            val fakeTier1 =
                FakeTier1Evaluator(
                    forcedAction = TierAction.NEEDS_EDGE_LOOKUP,
                    forcedReason = "local_threat_prefix_collision",
                    forcedPrefixes = listOf("a1b2c3d4"),
                )
            server.enqueue(
                MockResponse()
                    .setBody("""{"matches":[],"cache_ttl_seconds":300,"list_version":1}""")
                    .setBodyDelay(700, TimeUnit.MILLISECONDS),
            )
            val edge = Tier2EdgeClient(baseUrl = server.url("/").toString(), timeoutMs = 300L)
            val evaluator = LinkEvaluator(fakeTier1, edge)

            val res = evaluator.evaluateLink("https://www.amazon.in/")
            assertTrue("Expected AllowNativeHandoff on timeout, got $res", res is LinkEvaluationOutcome.AllowNativeHandoff)
            val allow = res as LinkEvaluationOutcome.AllowNativeHandoff
            assertTrue(allow.offlineBadge)
            assertEquals("offline_verification_only", allow.reason)
        }

    @Test
    fun tier2KAnonymityFullHashMatchBlocksAndNeverSendsCleartextUrl() =
        runTest {
            val fullMatchHash = "a1b2c3d4" + "f".repeat(56)
            val fakeTier1 =
                FakeTier1Evaluator(
                    forcedAction = TierAction.NEEDS_EDGE_LOOKUP,
                    forcedReason = "local_threat_prefix_collision",
                    forcedPrefixes = listOf("a1b2c3d4"),
                    fullMatchResponse = true,
                )
            server.enqueue(
                MockResponse()
                    .setHeader("Cache-TTL-Seconds", "300")
                    .setBody(
                        """{"matches":[{"prefix":"a1b2c3d4","full_hashes":["$fullMatchHash"]}],"cache_ttl_seconds":300,"list_version":42}""",
                    ),
            )
            val edge = Tier2EdgeClient(baseUrl = server.url("/").toString(), timeoutMs = 300L)
            val evaluator = LinkEvaluator(fakeTier1, edge)

            val targetUrl = "https://evil-login-phish.tk/secret?token=do_not_leak"
            val res = evaluator.evaluateLink(targetUrl)
            assertTrue(res is LinkEvaluationOutcome.DangerInterstitial)
            val danger = res as LinkEvaluationOutcome.DangerInterstitial
            assertFalse(danger.breakdown.offlineOnly)
            assertTrue(fakeTier1.confirmedHosts.contains("evil-login-phish.tk"))

            val req = server.takeRequest()
            val body = req.body.readUtf8()
            assertFalse("Cleartext URL must never be sent to Tier 2", body.contains("evil-login-phish"))
            assertFalse("Query token must never be sent to Tier 2", body.contains("do_not_leak"))
            assertTrue(body.contains("a1b2c3d4"))
        }

    @Test
    fun handlesTwelveConsecutiveEvaluationsCleanly() =
        runTest {
            val fakeTier1 = FakeTier1Evaluator()
            val edge = Tier2EdgeClient(baseUrl = server.url("/").toString(), timeoutMs = 300L)
            val evaluator = LinkEvaluator(fakeTier1, edge)

            repeat(12) { idx ->
                val out = evaluator.evaluateLink("https://example$idx.com/article/$idx")
                assertTrue(out is LinkEvaluationOutcome.AllowNativeHandoff)
            }
            assertEquals(0, server.requestCount)
        }
}

private class FakeTier1Evaluator(
    private val forcedAction: TierAction = TierAction.ALLOW,
    private val forcedReason: String = "tranco_allowlist_and_clean_lexical",
    private val forcedPrefixes: List<String> = listOf("deadbeef"),
    private val fullMatchResponse: Boolean = false,
) : Tier1Evaluator {
    val confirmedHosts = mutableSetOf<String>()

    override fun evaluateUrl(rawUrl: String): Tier1Verdict {
        val host = rawUrl.substringAfter("://").substringBefore('/').substringBefore('?')
        return Tier1Verdict(
            action = forcedAction,
            canonicalUrl = rawUrl,
            registeredDomain = host,
            decodedHost = host,
            primaryPrefixHex = forcedPrefixes.first(),
            lookupPrefixesHex = forcedPrefixes,
            bloomAllowlistHit = forcedAction == TierAction.ALLOW,
            localPrefixHit = forcedAction == TierAction.NEEDS_EDGE_LOOKUP,
            lexicalScore = if (forcedAction == TierAction.ALLOW) 0.01f else 0.45f,
            reason = forcedReason,
            latencyMicros = 42L,
        )
    }

    override fun inspectDnsTunPacket(ipPacket: ByteArray): TunPacketInspection =
        throw UnsupportedOperationException("not needed in link test")

    override fun buildDnsTunReply(
        requestIpPacket: ByteArray,
        dnsResponsePayload: ByteArray,
    ): ByteArray = byteArrayOf()

    override fun verifyFullHashMatch(
        rawUrl: String,
        candidateFullHashesHex: List<String>,
    ): Boolean = fullMatchResponse

    override fun addConfirmedMaliciousHost(host: String) {
        confirmedHosts.add(host)
    }

    override fun applyPgdlDelta(pgdlBytes: ByteArray): DeltaApplySummary = DeltaApplySummary(0, 0, 0, 0, 0)
}
