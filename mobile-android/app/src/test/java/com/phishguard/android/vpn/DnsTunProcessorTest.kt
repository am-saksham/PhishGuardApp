package com.phishguard.android.vpn

import com.phishguard.android.engine.DeltaApplySummary
import com.phishguard.android.engine.Tier1Evaluator
import com.phishguard.android.engine.Tier1Verdict
import com.phishguard.android.engine.TierAction
import com.phishguard.android.engine.TunDecision
import com.phishguard.android.engine.TunPacketInspection
import com.phishguard.android.network.DeltaFetchResult
import com.phishguard.android.network.EdgeLookupApi
import com.phishguard.android.network.PrefixLookupResult
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class DnsTunProcessorTest {
    @Test
    fun confirmedMaliciousDnsQueryWritesNxdomainAndFiresNotificationWithoutUpstreamForward() =
        runTest {
            val nxBytes = byteArrayOf(0x45, 0x00, 0x00, 0x30)
            val tier1 =
                StubTunTier1(
                    decision = TunDecision.BLOCK_NXDOMAIN,
                    domain = "evil-phish.tk",
                    nxdomainPacket = nxBytes,
                    verdictAction = TierAction.BLOCK,
                )
            var forwarded = false
            val writtenPackets = mutableListOf<ByteArray>()
            val notifications = mutableListOf<Pair<String, String>>()

            val processor =
                DnsTunProcessor(
                    tier1 = tier1,
                    edgeClient = null,
                    scope = this,
                    forwardDnsPayload = {
                        forwarded = true
                        null
                    },
                    writeTunPacket = { writtenPackets.add(it) },
                    onBlockedDomain = { d, r -> notifications.add(d to r) },
                )

            processor.processPacket(byteArrayOf(0x45, 0x00))
            advanceUntilIdle()

            assertEquals(false, forwarded)
            assertEquals(1, writtenPackets.size)
            assertArrayEquals(nxBytes, writtenPackets.first())
            assertEquals(listOf("evil-phish.tk" to "confirmed_malicious_host"), notifications)
        }

    @Test
    fun cleanDnsQueryForwardsUpstreamAndWritesWrappedReply() =
        runTest {
            val rawQuery = byteArrayOf(0x12, 0x34, 0x01, 0x00)
            val rawReply = byteArrayOf(0x12, 0x34, 0x81.toByte(), 0x80.toByte())
            val wrappedIpReply = byteArrayOf(0x45, 0x00, 0x00, 0x40)
            val tier1 =
                StubTunTier1(
                    decision = TunDecision.FORWARD_UPSTREAM,
                    domain = "www.google.com",
                    queryPayload = rawQuery,
                    wrappedReply = wrappedIpReply,
                    verdictAction = TierAction.ALLOW,
                )
            val writtenPackets = mutableListOf<ByteArray>()
            val notifications = mutableListOf<Pair<String, String>>()

            val processor =
                DnsTunProcessor(
                    tier1 = tier1,
                    edgeClient = null,
                    scope = this,
                    forwardDnsPayload = { q ->
                        assertArrayEquals(rawQuery, q)
                        rawReply
                    },
                    writeTunPacket = { writtenPackets.add(it) },
                    onBlockedDomain = { d, r -> notifications.add(d to r) },
                )

            processor.processPacket(byteArrayOf(0x45, 0x00))
            advanceUntilIdle()

            assertEquals(1, writtenPackets.size)
            assertArrayEquals(wrappedIpReply, writtenPackets.first())
            assertTrue(notifications.isEmpty())
        }

    @Test
    fun suspiciousDnsQueryConfirmsViaTier2AndRegistersMaliciousHost() =
        runTest {
            val tier1 =
                StubTunTier1(
                    decision = TunDecision.FORWARD_UPSTREAM,
                    domain = "new-phish-bank.xyz",
                    verdictAction = TierAction.NEEDS_EDGE_LOOKUP,
                    fullHashMatches = true,
                )
            val edge =
                object : EdgeLookupApi {
                    override suspend fun lookupPrefixes(prefixesHex: List<String>): PrefixLookupResult =
                        PrefixLookupResult(
                            candidateFullHashesHex = listOf("a1b2c3d4" + "0".repeat(56)),
                            cacheTtlSeconds = 300L,
                            listVersion = 5L,
                            fromLocalCache = false,
                        )

                    override suspend fun fetchDelta(sinceVersion: Long): DeltaFetchResult = DeltaFetchResult(byteArrayOf(), 5L)
                }
            val notifications = mutableListOf<Pair<String, String>>()

            val processor =
                DnsTunProcessor(
                    tier1 = tier1,
                    edgeClient = edge,
                    scope = this,
                    forwardDnsPayload = { null },
                    writeTunPacket = {},
                    onBlockedDomain = { d, r -> notifications.add(d to r) },
                )

            processor.processPacket(byteArrayOf(0x45, 0x00))
            advanceUntilIdle()

            assertTrue("new-phish-bank.xyz" in tier1.confirmedHosts)
            assertEquals(listOf("new-phish-bank.xyz" to "tier2_k_anonymity_confirmed"), notifications)
        }

    @Test
    fun firstSuspiciousDnsQueryRepliesWithNxdomainWithoutUpstreamLeakWhenConfirmed() =
        runTest {
            val nxBytes = byteArrayOf(0x45, 0x00, 0x00, 0x3A)
            val tier1 =
                StubTunTier1(
                    decision = TunDecision.FORWARD_UPSTREAM,
                    domain = "first-hit-phish.xyz",
                    nxdomainPacket = nxBytes,
                    verdictAction = TierAction.NEEDS_EDGE_LOOKUP,
                    fullHashMatches = true,
                    flipToBlockOnConfirm = true,
                )
            val edge =
                object : EdgeLookupApi {
                    override suspend fun lookupPrefixes(prefixesHex: List<String>): PrefixLookupResult =
                        PrefixLookupResult(
                            candidateFullHashesHex = listOf("a1b2c3d4" + "0".repeat(56)),
                            cacheTtlSeconds = 300L,
                            listVersion = 5L,
                            fromLocalCache = false,
                        )

                    override suspend fun fetchDelta(sinceVersion: Long): DeltaFetchResult = DeltaFetchResult(byteArrayOf(), 5L)
                }
            var forwarded = false
            val writtenPackets = mutableListOf<ByteArray>()

            val processor =
                DnsTunProcessor(
                    tier1 = tier1,
                    edgeClient = edge,
                    scope = this,
                    forwardDnsPayload = {
                        forwarded = true
                        null
                    },
                    writeTunPacket = { writtenPackets.add(it) },
                    onBlockedDomain = { _, _ -> },
                )

            processor.processPacket(byteArrayOf(0x45, 0x00))
            advanceUntilIdle()

            assertEquals(false, forwarded)
            assertEquals(1, writtenPackets.size)
            assertArrayEquals(nxBytes, writtenPackets.first())
        }

    @Test
    fun mergeUpstreamDnsCandidatesFiltersVpnIpsAndAppendsOrderedFallbacks() {
        val merged =
            PhishGuardVpnService.mergeUpstreamDnsCandidates(
                discoveredIps = listOf("10.0.0.1", "8.8.8.8", "127.0.0.1", "192.168.1.1", "8.8.8.8"),
            )
        assertEquals(listOf("8.8.8.8", "192.168.1.1", "4.2.2.2", "1.1.1.1"), merged)
    }
}

private class StubTunTier1(
    private val decision: TunDecision,
    private val domain: String,
    private val queryPayload: ByteArray = byteArrayOf(1, 2),
    private val nxdomainPacket: ByteArray = byteArrayOf(),
    private val wrappedReply: ByteArray = byteArrayOf(),
    private val verdictAction: TierAction,
    private val fullHashMatches: Boolean = false,
    private val flipToBlockOnConfirm: Boolean = false,
) : Tier1Evaluator {
    val confirmedHosts = mutableSetOf<String>()

    override fun evaluateUrl(rawUrl: String): Tier1Verdict = dummyVerdict()

    override fun inspectDnsTunPacket(ipPacket: ByteArray): TunPacketInspection {
        val currentDecision =
            if (flipToBlockOnConfirm && domain in confirmedHosts) {
                TunDecision.BLOCK_NXDOMAIN
            } else {
                decision
            }
        return TunPacketInspection(
            decision = currentDecision,
            domain = domain,
            dnsQueryPayload = queryPayload,
            nxdomainIpPacket = nxdomainPacket,
            verdict = dummyVerdict(),
        )
    }

    override fun buildDnsTunReply(
        requestIpPacket: ByteArray,
        dnsResponsePayload: ByteArray,
    ): ByteArray = wrappedReply

    override fun verifyFullHashMatch(
        rawUrl: String,
        candidateFullHashesHex: List<String>,
    ): Boolean = fullHashMatches

    override fun addConfirmedMaliciousHost(host: String) {
        confirmedHosts.add(host)
    }

    override fun applyPgdlDelta(pgdlBytes: ByteArray): DeltaApplySummary = DeltaApplySummary(0, 0, 0, 0, 0)

    private fun dummyVerdict() =
        Tier1Verdict(
            action = verdictAction,
            canonicalUrl = "http://$domain/",
            registeredDomain = domain,
            decodedHost = domain,
            primaryPrefixHex = "a1b2c3d4",
            lookupPrefixesHex = listOf("a1b2c3d4"),
            bloomAllowlistHit = verdictAction == TierAction.ALLOW,
            localPrefixHit = verdictAction == TierAction.NEEDS_EDGE_LOOKUP,
            lexicalScore = 0.2f,
            reason = if (verdictAction == TierAction.BLOCK) "confirmed_malicious_host" else "ok",
            latencyMicros = 25L,
        )
}
