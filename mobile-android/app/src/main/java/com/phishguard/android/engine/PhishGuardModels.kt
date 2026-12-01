package com.phishguard.android.engine

enum class TierAction {
    ALLOW,
    NEEDS_EDGE_LOOKUP,
    BLOCK,
    INVALID_INPUT,
}

enum class TunDecision {
    FORWARD_UPSTREAM,
    BLOCK_NXDOMAIN,
    IGNORE_NON_DNS,
}

data class Tier1Verdict(
    val action: TierAction,
    val canonicalUrl: String,
    val registeredDomain: String,
    val decodedHost: String,
    val primaryPrefixHex: String,
    val lookupPrefixesHex: List<String>,
    val bloomAllowlistHit: Boolean,
    val localPrefixHit: Boolean,
    val lexicalScore: Float,
    val reason: String,
    val latencyMicros: Long,
)

data class TunPacketInspection(
    val decision: TunDecision,
    val domain: String,
    val dnsQueryPayload: ByteArray,
    val nxdomainIpPacket: ByteArray,
    val verdict: Tier1Verdict,
)

data class DeltaApplySummary(
    val fromVersion: Long,
    val toVersion: Long,
    val addedCount: Int,
    val removedCount: Int,
    val totalPrefixes: Int,
)

data class RiskBreakdown(
    val url: String,
    val canonicalUrl: String,
    val host: String,
    val decodedHost: String,
    val lexicalScore: Float,
    val verdictLabel: String,
    val signals: List<String>,
    val offlineOnly: Boolean,
    val domainAgeNote: String,
)

sealed interface LinkEvaluationOutcome {
    data class AllowNativeHandoff(
        val targetUrl: String,
        val offlineBadge: Boolean,
        val latencyMicros: Long,
        val reason: String,
    ) : LinkEvaluationOutcome

    data class DangerInterstitial(
        val targetUrl: String,
        val breakdown: RiskBreakdown,
    ) : LinkEvaluationOutcome

    data class InvalidUrl(
        val rawUrl: String,
        val reason: String,
    ) : LinkEvaluationOutcome
}
