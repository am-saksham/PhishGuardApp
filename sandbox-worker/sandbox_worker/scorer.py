from __future__ import annotations

from dataclasses import dataclass, field

from sandbox_worker.enricher import DomSignals, TlsInspectionResult
from sandbox_worker.phash import BrandMatchResult
from sandbox_worker.triage_llm import LlmTriageResult

MALICIOUS_THRESHOLD = 0.70
SUSPICIOUS_THRESHOLD = 0.40


@dataclass(frozen=True)
class MultiSignalInput:
    scheme: str
    lexical_score: float
    rdap_age_days: float | None
    tls: TlsInspectionResult
    dom: DomSignals
    phash: BrandMatchResult
    redirect_hops: int = 0


@dataclass(frozen=True)
class CalibratedVerdict:
    final_verdict: str  # malicious | suspicious | benign
    deterministic_score: float
    ensemble_score: float
    llm_invoked: bool
    llm_score: float | None
    signals: list[str] = field(default_factory=list)


def compute_deterministic_score(inp: MultiSignalInput) -> tuple[float, list[str]]:
    """
    Calibrated deterministic scoring rule combining RDAP age, TLS issuance age,
    credential/OTP DOM heuristics, brand logo pHash mismatch, and Tier 1 lexical score.
    """
    score = 0.0
    signals: list[str] = []

    if inp.phash.is_brand_clone:
        score += 0.55
        signals.append(
            f"phash_brand_clone:{inp.phash.matched_brand}(dist={inp.phash.min_hamming_distance})"
        )
    elif inp.phash.official_domain_match and inp.phash.matched_brand:
        score -= 0.25
        signals.append(f"official_brand_domain:{inp.phash.matched_brand}")

    if inp.rdap_age_days is not None:
        if inp.rdap_age_days < 7.0:
            score += 0.30
            signals.append(f"rdap_new_domain_lt7d:{inp.rdap_age_days:.1f}d")
        elif inp.rdap_age_days < 30.0:
            score += 0.18
            signals.append(f"rdap_young_domain_lt30d:{inp.rdap_age_days:.1f}d")
        elif inp.rdap_age_days >= 365.0:
            score -= 0.12
            signals.append(f"rdap_established_domain:{inp.rdap_age_days:.0f}d")

    if inp.scheme == "http":
        score += 0.12
        signals.append("plaintext_http_no_tls")
    elif not inp.tls.valid_tls:
        score += 0.15
        signals.append("invalid_or_untrusted_tls")
    elif inp.tls.cert_age_days is not None and inp.tls.cert_age_days <= 7.0:
        score += 0.12
        signals.append(f"fresh_tls_cert_le7d:{inp.tls.cert_age_days:.1f}d")

    if inp.dom.has_password_field:
        score += 0.22
        signals.append("dom_password_input")
    if inp.dom.has_otp_field:
        score += 0.18
        signals.append("dom_otp_or_pin_input")
    if inp.dom.cross_domain_form_action:
        score += 0.25
        signals.append("dom_cross_domain_form_action")

    if inp.lexical_score >= 0.80:
        score += 0.20
        signals.append(f"high_lexical_score:{inp.lexical_score:.2f}")
    elif inp.lexical_score >= 0.50:
        score += 0.10
        signals.append(f"moderate_lexical_score:{inp.lexical_score:.2f}")

    if inp.redirect_hops >= 3:
        score += 0.08
        signals.append(f"multi_hop_redirect:{inp.redirect_hops}")

    clamped = max(0.0, min(1.0, score))
    return clamped, signals


def should_invoke_llm(det_score: float, inp: MultiSignalInput) -> bool:
    """Invoke Gemini Flash-Lite strictly in the inconclusive deterministic band (0.30..0.70)."""
    if inp.phash.is_brand_clone:
        # High-confidence visual clone on non-official domain is already deterministic.
        return False
    return 0.30 <= det_score < MALICIOUS_THRESHOLD


def combine_with_llm(
    det_score: float,
    signals: list[str],
    llm: LlmTriageResult | None,
) -> CalibratedVerdict:
    """
    Combine deterministic signals with optional Gemini Flash-Lite score.
    LLM carries at most +/-0.18 bounded nudge and fails closed if schema validation fails,
    preventing indirect prompt injection from suppressing high-risk phishing verdicts.
    """
    final_signals = list(signals)
    ensemble = det_score
    llm_invoked = bool(llm and llm.invoked)
    llm_score: float | None = None

    if llm is not None and llm.invoked and llm.valid and llm.risk_score is not None:
        llm_score = llm.risk_score
        # Bounded nudge: +0.18 at llm=1.0, -0.10 max attenuation at llm=0.0
        nudge = (llm.risk_score - 0.5) * 0.36 if llm.risk_score >= 0.5 else (llm.risk_score - 0.5) * 0.20
        ensemble = max(0.0, min(1.0, det_score + nudge))
        final_signals.append(f"llm_triage_score:{llm.risk_score:.2f}")
        for code in llm.reason_codes:
            final_signals.append(f"llm_reason:{code}")
    elif llm is not None and llm.invoked and not llm.valid:
        final_signals.append(f"llm_fail_closed:{llm.error}")

    if ensemble >= MALICIOUS_THRESHOLD:
        verdict = "malicious"
    elif ensemble >= SUSPICIOUS_THRESHOLD:
        verdict = "suspicious"
    else:
        verdict = "benign"

    return CalibratedVerdict(
        final_verdict=verdict,
        deterministic_score=round(det_score, 4),
        ensemble_score=round(ensemble, 4),
        llm_invoked=llm_invoked,
        llm_score=llm_score,
        signals=final_signals,
    )
