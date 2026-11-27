from decimal import Decimal, ROUND_HALF_UP
from typing import Any

# ============================================================
# BRIDG SECURITY - RISK SCORING ENGINE
# Model: risk_v2_comprehensive
# Reproducible, explainable, multi-tier risk calculation.
# ============================================================

RISK_MODEL_VERSION = "risk_v2_comprehensive"

SEVERITY_BASE_POINTS = {
    "critical": Decimal("10.0"),
    "high": Decimal("7.0"),
    "medium": Decimal("4.0"),
    "low": Decimal("2.0"),
    "informational": Decimal("0.5"),
}

CONFIDENCE_MULTIPLIERS = {
    "high": Decimal("1.0"),
    "medium": Decimal("0.80"),
    "low": Decimal("0.50"),
}

ENVIRONMENT_FACTORS = {
    "production": Decimal("1.25"),
    "staging": Decimal("1.00"),
    "development": Decimal("0.80"),
}


def classify_finding_risk(score: float | Decimal) -> str:
    """Classify 0-10 individual finding score into severity tier."""
    val = Decimal(str(score))
    if val >= Decimal("7.5"):
        return "critical"
    if val >= Decimal("5.0"):
        return "high"
    if val >= Decimal("2.5"):
        return "medium"
    if val > Decimal("0.0"):
        return "low"
    return "healthy"


def classify_assessment_risk(score: float | Decimal) -> str:
    """Classify 0-100 aggregated assessment / target / org risk score."""
    val = Decimal(str(score))
    if val >= Decimal("75.0"):
        return "critical"
    if val >= Decimal("50.0"):
        return "high"
    if val >= Decimal("20.0"):
        return "medium"
    if val > Decimal("0.0"):
        return "low"
    return "healthy"


def classify_risk_level(score: float | Decimal, is_assessment: bool = False) -> str:
    """Classify score into standard risk tier."""
    if is_assessment or Decimal(str(score)) > Decimal("10.0"):
        return classify_assessment_risk(score)
    return classify_finding_risk(score)


def score_finding(
    finding: dict,
    environment: str = "staging",
    endpoint: dict | None = None,
) -> dict:
    """
    Calculate deterministic, explainable risk score for an individual finding.
    Returns copy of finding with risk_score, risk_level, and risk_factors.
    """
    severity = str(finding.get("severity") or "informational").lower()
    confidence = str(finding.get("confidence") or "medium").lower()

    base_points = SEVERITY_BASE_POINTS.get(severity, Decimal("0.5"))
    confidence_mult = CONFIDENCE_MULTIPLIERS.get(confidence, Decimal("0.75"))

    # Exposure factor
    exposure_mult = Decimal("1.0")
    exposure_reason = "Standard exposure"

    if endpoint:
        auth_required = endpoint.get("auth_required")
        path = str(endpoint.get("path") or "").lower()

        if auth_required is False:
            exposure_mult = Decimal("1.15")
            exposure_reason = "Publicly accessible endpoint without authentication"
        elif any(token in path for token in ("/admin", "/manage", "/system")):
            exposure_mult = Decimal("1.10")
            exposure_reason = "Administrative function endpoint"

    raw_score = (base_points * confidence_mult * exposure_mult).quantize(
        Decimal("0.01"),
        rounding=ROUND_HALF_UP,
    )

    # Capped at 10.0 scale
    final_score = min(Decimal("10.0"), max(Decimal("0.0"), raw_score))

    result = dict(finding)
    result["risk_score"] = float(final_score)
    result["risk_level"] = classify_finding_risk(final_score)
    result["risk_factors"] = {
        "model_version": RISK_MODEL_VERSION,
        "base_severity_points": float(base_points),
        "confidence_multiplier": float(confidence_mult),
        "exposure_multiplier": float(exposure_mult),
        "exposure_context": exposure_reason,
    }
    return result


def score_assessment(
    findings: list[dict],
    environment: str = "staging",
) -> dict:
    """
    Score an entire assessment based on scored findings with diminishing risk saturation
    and environment weighting.
    """
    scored_findings = [
        score_finding(f, environment=environment)
        for f in findings
    ]

    env_factor = ENVIRONMENT_FACTORS.get(environment.lower(), Decimal("1.0"))

    # Weighted cumulative score with non-linear saturation
    # High and critical findings drive the primary score; multiple lower issues add marginal risk
    accumulated_risk = Decimal("0")
    for f in scored_findings:
        sev = f.get("severity")
        f_score = Decimal(str(f["risk_score"]))

        if sev == "critical":
            weight = Decimal("1.5")
        elif sev == "high":
            weight = Decimal("1.2")
        elif sev == "medium":
            weight = Decimal("0.8")
        elif sev == "low":
            weight = Decimal("0.4")
        else:
            weight = Decimal("0.1")

        accumulated_risk += f_score * weight

    # Scale and apply environment factor
    scaled_score = (accumulated_risk * Decimal("2.5") * env_factor).quantize(
        Decimal("0.01"),
        rounding=ROUND_HALF_UP,
    )

    assessment_score = min(Decimal("100.0"), max(Decimal("0.0"), scaled_score))

    return {
        "findings": scored_findings,
        "risk_score": float(assessment_score),
        "risk_level": classify_assessment_risk(assessment_score),
        "risk_model_version": RISK_MODEL_VERSION,
        "environment": environment,
        "environment_factor": float(env_factor),
    }


def calculate_target_risk(
    active_findings: list[dict],
    environment: str = "staging",
) -> dict:
    """Calculate the current operational risk posture of a target."""
    return score_assessment(active_findings, environment=environment)


def calculate_organization_risk(target_assessments: list[dict]) -> dict:
    """Calculate overall organization risk score as weighted average of targets."""
    if not target_assessments:
        return {
            "risk_score": 0.0,
            "risk_level": "healthy",
            "model_version": RISK_MODEL_VERSION,
        }

    total_score = sum(Decimal(str(t.get("risk_score", 0))) for t in target_assessments)
    avg_score = (total_score / Decimal(len(target_assessments))).quantize(
        Decimal("0.01"),
        rounding=ROUND_HALF_UP,
    )

    return {
        "risk_score": float(avg_score),
        "risk_level": classify_assessment_risk(avg_score),
        "model_version": RISK_MODEL_VERSION,
    }
