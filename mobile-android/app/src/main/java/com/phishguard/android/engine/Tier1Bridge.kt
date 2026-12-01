package com.phishguard.android.engine

import uniffi.phishguard_core.LocalVerdict
import uniffi.phishguard_core.TunDnsDecision
import uniffi.phishguard_core.VerdictAction
import uniffi.phishguard_core.addConfirmedMaliciousHost as rustAddConfirmedMaliciousHost
import uniffi.phishguard_core.applyPgdlDelta as rustApplyPgdlDelta
import uniffi.phishguard_core.buildDnsTunReply as rustBuildDnsTunReply
import uniffi.phishguard_core.evaluateUrl as rustEvaluateUrl
import uniffi.phishguard_core.inspectDnsTunPacket as rustInspectDnsTunPacket
import uniffi.phishguard_core.verifyFullHashMatch as rustVerifyFullHashMatch

/**
 * Abstraction over the Tier 1 Rust/ONNX core via UniFFI so OS integration and evaluation
 * pipelines remain fully unit-testable on the JVM without requiring a connected emulator.
 */
interface Tier1Evaluator {
    fun evaluateUrl(rawUrl: String): Tier1Verdict

    fun inspectDnsTunPacket(ipPacket: ByteArray): TunPacketInspection

    fun buildDnsTunReply(
        requestIpPacket: ByteArray,
        dnsResponsePayload: ByteArray,
    ): ByteArray

    fun verifyFullHashMatch(
        rawUrl: String,
        candidateFullHashesHex: List<String>,
    ): Boolean

    fun addConfirmedMaliciousHost(host: String)

    fun applyPgdlDelta(pgdlBytes: ByteArray): DeltaApplySummary
}

class UniFfiTier1Evaluator : Tier1Evaluator {
    override fun evaluateUrl(rawUrl: String): Tier1Verdict = rustEvaluateUrl(rawUrl).toDomain()

    override fun inspectDnsTunPacket(ipPacket: ByteArray): TunPacketInspection {
        val raw = rustInspectDnsTunPacket(ipPacket)
        val decision =
            when (raw.decision) {
                TunDnsDecision.FORWARD_UPSTREAM -> TunDecision.FORWARD_UPSTREAM
                TunDnsDecision.BLOCK_NXDOMAIN -> TunDecision.BLOCK_NXDOMAIN
                TunDnsDecision.IGNORE_NON_DNS -> TunDecision.IGNORE_NON_DNS
            }
        return TunPacketInspection(
            decision = decision,
            domain = raw.domain,
            dnsQueryPayload = raw.dnsQueryPayload,
            nxdomainIpPacket = raw.nxdomainIpPacket,
            verdict = raw.verdict.toDomain(),
        )
    }

    override fun buildDnsTunReply(
        requestIpPacket: ByteArray,
        dnsResponsePayload: ByteArray,
    ): ByteArray = rustBuildDnsTunReply(requestIpPacket, dnsResponsePayload)

    override fun verifyFullHashMatch(
        rawUrl: String,
        candidateFullHashesHex: List<String>,
    ): Boolean = rustVerifyFullHashMatch(rawUrl, candidateFullHashesHex)

    override fun addConfirmedMaliciousHost(host: String) {
        rustAddConfirmedMaliciousHost(host)
    }

    override fun applyPgdlDelta(pgdlBytes: ByteArray): DeltaApplySummary {
        val res = rustApplyPgdlDelta(pgdlBytes)
        return DeltaApplySummary(
            fromVersion = res.fromVersion.toLong(),
            toVersion = res.toVersion.toLong(),
            addedCount = res.addedCount.toInt(),
            removedCount = res.removedCount.toInt(),
            totalPrefixes = res.totalPrefixes.toInt(),
        )
    }
}

private fun LocalVerdict.toDomain(): Tier1Verdict {
    val mappedAction =
        when (action) {
            VerdictAction.ALLOW -> TierAction.ALLOW
            VerdictAction.NEEDS_EDGE_LOOKUP -> TierAction.NEEDS_EDGE_LOOKUP
            VerdictAction.BLOCK -> TierAction.BLOCK
            VerdictAction.INVALID_INPUT -> TierAction.INVALID_INPUT
        }
    return Tier1Verdict(
        action = mappedAction,
        canonicalUrl = canonicalUrl,
        registeredDomain = registeredDomain,
        decodedHost = decodedHost,
        primaryPrefixHex = primaryPrefixHex,
        lookupPrefixesHex = lookupPrefixesHex,
        bloomAllowlistHit = bloomAllowlistHit,
        localPrefixHit = localPrefixHit,
        lexicalScore = lexicalScore,
        reason = reason,
        latencyMicros = latencyMicros.toLong(),
    )
}
