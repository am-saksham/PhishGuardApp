package com.phishguard.android.vpn

import com.phishguard.android.engine.Tier1Evaluator
import com.phishguard.android.engine.TierAction
import com.phishguard.android.engine.TunDecision
import com.phishguard.android.network.EdgeLookupApi
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap

/**
 * Pure, testable coordinator for Layer 0 DNS TUN packet inspection.
 * Separates Rust DNS/NXDOMAIN inspection and Tier 2 confirmation from Android ParcelFileDescriptor I/O.
 */
class DnsTunProcessor(
    private val tier1: Tier1Evaluator,
    private val edgeClient: EdgeLookupApi?,
    private val scope: CoroutineScope,
    private val forwardDnsPayload: (ByteArray) -> ByteArray?,
    private val writeTunPacket: (ByteArray) -> Unit,
    private val onBlockedDomain: (domain: String, reason: String) -> Unit,
) {
    private val inFlightEdgeLookups = ConcurrentHashMap<String, Deferred<Boolean>>()

    fun processPacket(ipPacket: ByteArray) {
        val inspection = tier1.inspectDnsTunPacket(ipPacket)
        when (inspection.decision) {
            TunDecision.IGNORE_NON_DNS -> return

            TunDecision.BLOCK_NXDOMAIN -> {
                if (inspection.nxdomainIpPacket.isNotEmpty()) {
                    writeTunPacket(inspection.nxdomainIpPacket)
                }
                VpnStateStore.recordBlocked(inspection.domain)
                onBlockedDomain(inspection.domain, inspection.verdict.reason)
            }

            TunDecision.FORWARD_UPSTREAM -> {
                VpnStateStore.recordInspected()
                val shouldCheckEdge =
                    inspection.verdict.action == TierAction.NEEDS_EDGE_LOOKUP &&
                        edgeClient != null &&
                        inspection.verdict.lookupPrefixesHex.isNotEmpty()
                scope.launch {
                    if (shouldCheckEdge) {
                        val confirmed =
                            awaitEdgeConfirmation(
                                domain = inspection.domain,
                                prefixesHex = inspection.verdict.lookupPrefixesHex,
                            )
                        if (confirmed) {
                            val blocked = tier1.inspectDnsTunPacket(ipPacket)
                            if (blocked.nxdomainIpPacket.isNotEmpty()) {
                                writeTunPacket(blocked.nxdomainIpPacket)
                            }
                            return@launch
                        }
                    }

                    val replyDns = forwardDnsPayload(inspection.dnsQueryPayload)
                    if (replyDns != null) {
                        val ipReply = tier1.buildDnsTunReply(ipPacket, replyDns)
                        if (ipReply.isNotEmpty()) {
                            writeTunPacket(ipReply)
                        }
                    }
                }
            }
        }
    }

    private suspend fun awaitEdgeConfirmation(
        domain: String,
        prefixesHex: List<String>,
    ): Boolean {
        val api = edgeClient ?: return false
        val newDeferred = CompletableDeferred<Boolean>()
        val existing = inFlightEdgeLookups.putIfAbsent(domain, newDeferred)
        if (existing != null) {
            return existing.await()
        }

        return try {
            val res = api.lookupPrefixes(prefixesHex)
            val targetUrl = "http://$domain/"
            val matched =
                res.candidateFullHashesHex.isNotEmpty() &&
                    tier1.verifyFullHashMatch(targetUrl, res.candidateFullHashesHex)
            if (matched) {
                tier1.addConfirmedMaliciousHost(domain)
                VpnStateStore.recordBlocked(domain)
                onBlockedDomain(domain, "tier2_k_anonymity_confirmed")
            }
            newDeferred.complete(matched)
            matched
        } catch (_: Exception) {
            // Fail open gracefully on offline or 300ms timeout
            newDeferred.complete(false)
            false
        } finally {
            inFlightEdgeLookups.remove(domain, newDeferred)
        }
    }
}
