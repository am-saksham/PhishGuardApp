package com.phishguard.android.engine

import com.phishguard.android.network.EdgeLookupApi
import java.io.IOException

/**
 * Coordinates Tier 1 (<15ms on-device Rust + ONNX) -> Tier 2 (300ms k-anonymity lookup)
 * with fail-safe offline degradation so benign links are never falsely blocked on network errors.
 */
class LinkEvaluator(
    private val tier1: Tier1Evaluator,
    private val tier2: EdgeLookupApi?,
) {
    suspend fun evaluateLink(rawUrl: String): LinkEvaluationOutcome {
        val local = tier1.evaluateUrl(rawUrl)

        return when (local.action) {
            TierAction.INVALID_INPUT -> {
                LinkEvaluationOutcome.InvalidUrl(rawUrl = rawUrl, reason = local.reason)
            }

            TierAction.ALLOW -> {
                LinkEvaluationOutcome.AllowNativeHandoff(
                    targetUrl = local.canonicalUrl.ifBlank { rawUrl },
                    offlineBadge = false,
                    latencyMicros = local.latencyMicros,
                    reason = local.reason,
                )
            }

            TierAction.BLOCK -> {
                LinkEvaluationOutcome.DangerInterstitial(
                    targetUrl = local.canonicalUrl.ifBlank { rawUrl },
                    breakdown =
                        buildBreakdown(
                            rawUrl = rawUrl,
                            local = local,
                            verdictLabel = "Confirmed Malicious Threat",
                            feedMatch = true,
                            offlineOnly = false,
                            domainAgeNote = "Confirmed locally via threat intelligence index.",
                        ),
                )
            }

            TierAction.NEEDS_EDGE_LOOKUP -> {
                escalateToTier2(rawUrl = rawUrl, local = local)
            }
        }
    }

    private suspend fun escalateToTier2(
        rawUrl: String,
        local: Tier1Verdict,
    ): LinkEvaluationOutcome {
        val target = local.canonicalUrl.ifBlank { rawUrl }
        val suspiciousLexical = local.reason == "suspicious_lexical_score"

        if (tier2 == null || local.lookupPrefixesHex.isEmpty()) {
            return offlineFallback(rawUrl, target, local, suspiciousLexical)
        }

        return try {
            val edgeResult = tier2.lookupPrefixes(local.lookupPrefixesHex)
            val fullMatch =
                edgeResult.candidateFullHashesHex.isNotEmpty() &&
                    tier1.verifyFullHashMatch(target, edgeResult.candidateFullHashesHex)

            if (fullMatch) {
                val host = extractHost(target)
                if (host.isNotBlank()) {
                    tier1.addConfirmedMaliciousHost(host)
                }
                LinkEvaluationOutcome.DangerInterstitial(
                    targetUrl = target,
                    breakdown =
                        buildBreakdown(
                            rawUrl = rawUrl,
                            local = local,
                            verdictLabel = "Known Phishing URL (Tier 2 Verified)",
                            feedMatch = true,
                            offlineOnly = false,
                            domainAgeNote =
                                "Matched 32-byte SHA-256 threat hash via k-anonymity lookup " +
                                    "(list v${edgeResult.listVersion}).",
                        ),
                )
            } else if (suspiciousLexical) {
                LinkEvaluationOutcome.DangerInterstitial(
                    targetUrl = target,
                    breakdown =
                        buildBreakdown(
                            rawUrl = rawUrl,
                            local = local,
                            verdictLabel = "Suspicious Lexical Signals",
                            feedMatch = false,
                            offlineOnly = false,
                            domainAgeNote =
                                "Unknown to global threat feeds; queued for Tier 3 RDAP/sandbox " +
                                    "domain age and logo inspection (query params stripped).",
                        ),
                )
            } else {
                // Prefix collision resolved negative against full 32-byte hashes -> safe to hand off!
                LinkEvaluationOutcome.AllowNativeHandoff(
                    targetUrl = target,
                    offlineBadge = false,
                    latencyMicros = local.latencyMicros,
                    reason = "tier2_k_anonymity_clear",
                )
            }
        } catch (_: IOException) {
            offlineFallback(rawUrl, target, local, suspiciousLexical)
        } catch (_: Exception) {
            offlineFallback(rawUrl, target, local, suspiciousLexical)
        }
    }

    private fun offlineFallback(
        rawUrl: String,
        target: String,
        local: Tier1Verdict,
        suspiciousLexical: Boolean,
    ): LinkEvaluationOutcome {
        // Never falsely flag a benign prefix-collision site when Tier 2 times out (>300ms) or is offline.
        if (!suspiciousLexical) {
            return LinkEvaluationOutcome.AllowNativeHandoff(
                targetUrl = target,
                offlineBadge = true,
                latencyMicros = local.latencyMicros,
                reason = "offline_verification_only",
            )
        }
        return LinkEvaluationOutcome.DangerInterstitial(
            targetUrl = target,
            breakdown =
                buildBreakdown(
                    rawUrl = rawUrl,
                    local = local,
                    verdictLabel = "Suspicious Link (Offline Verification Only)",
                    feedMatch = false,
                    offlineOnly = true,
                    domainAgeNote =
                        "Tier 2 cloud check timed out (300ms) or device is offline; " +
                            "verdict based solely on on-device lexical model.",
                ),
        )
    }

    private fun buildBreakdown(
        rawUrl: String,
        local: Tier1Verdict,
        verdictLabel: String,
        feedMatch: Boolean,
        offlineOnly: Boolean,
        domainAgeNote: String,
    ): RiskBreakdown {
        val signals = mutableListOf<String>()
        if (feedMatch) {
            signals.add("Confirmed threat feed 32-byte SHA-256 hash match")
        } else if (local.localPrefixHit) {
            signals.add("Local 4-byte SHA-256 threat prefix collision")
        }

        val host = extractHost(local.canonicalUrl.ifBlank { rawUrl })
        if (host.contains("xn--")) {
            signals.add("IDN / Punycode homograph encoding (${local.decodedHost})")
        }
        if (local.lexicalScore >= 0.5f) {
            val pct = (local.lexicalScore * 100f).toInt()
            signals.add("On-device LightGBM lexical risk score: $pct%")
        }
        if (!local.bloomAllowlistHit) {
            signals.add("Domain absent from Tranco Top 100k allowlist")
        }
        if (local.canonicalUrl.startsWith("http://")) {
            signals.add("Unencrypted HTTP transport (no TLS)")
        }
        if (signals.isEmpty()) {
            signals.add("Heuristic escalation: ${local.reason}")
        }

        return RiskBreakdown(
            url = rawUrl,
            canonicalUrl = local.canonicalUrl.ifBlank { rawUrl },
            host = host,
            decodedHost = local.decodedHost.ifBlank { host },
            lexicalScore = local.lexicalScore,
            verdictLabel = verdictLabel,
            signals = signals,
            offlineOnly = offlineOnly,
            domainAgeNote = domainAgeNote,
        )
    }

    private fun extractHost(url: String): String {
        val afterScheme = url.substringAfter("://", url)
        val authority = afterScheme.substringBefore('/').substringBefore('?').substringBefore('#')
        return authority.substringAfterLast('@').substringBefore(':')
    }
}
