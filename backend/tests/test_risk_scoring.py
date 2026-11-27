import pytest
from app.services.risk_scoring import (
    score_finding,
    score_assessment,
    calculate_target_risk,
    calculate_organization_risk,
    classify_finding_risk,
    classify_assessment_risk,
    classify_risk_level,
)


def test_score_finding_critical():
    finding = {"severity": "critical", "confidence": "high"}
    scored = score_finding(finding)
    assert scored["risk_score"] == 10.0
    assert scored["risk_level"] == "critical"


def test_score_finding_medium_medium_confidence():
    finding = {"severity": "medium", "confidence": "medium"}
    scored = score_finding(finding)
    # base 4.0 * 0.8 = 3.2
    assert scored["risk_score"] == 3.2
    assert scored["risk_level"] == "medium"


def test_score_finding_exposure_modifier():
    finding = {"severity": "high", "confidence": "high"}
    endpoint_public = {"auth_required": False, "path": "/api/keys"}
    scored = score_finding(finding, endpoint=endpoint_public)
    # base 7.0 * 1.0 * 1.15 = 8.05
    assert scored["risk_score"] == 8.05
    assert scored["risk_level"] == "critical"


def test_score_assessment_environment_weighting():
    findings = [
        {"severity": "critical", "confidence": "high"},
        {"severity": "high", "confidence": "high"},
    ]
    prod_res = score_assessment(findings, environment="production")
    dev_res = score_assessment(findings, environment="development")

    assert prod_res["risk_score"] > dev_res["risk_score"]
    assert prod_res["environment"] == "production"
    assert dev_res["environment"] == "development"


def test_calculate_organization_risk():
    targets = [
        {"risk_score": 80.0},
        {"risk_score": 40.0},
    ]
    org_risk = calculate_organization_risk(targets)
    assert org_risk["risk_score"] == 60.0
    assert org_risk["risk_level"] == "high"


def test_classify_risk_level():
    # Finding 0-10 scale
    assert classify_finding_risk(9.0) == "critical"
    assert classify_finding_risk(6.0) == "high"
    assert classify_finding_risk(3.0) == "medium"
    assert classify_finding_risk(1.0) == "low"
    assert classify_finding_risk(0.0) == "healthy"

    # Assessment 0-100 scale
    assert classify_assessment_risk(85.0) == "critical"
    assert classify_assessment_risk(55.0) == "high"
    assert classify_assessment_risk(25.0) == "medium"
    assert classify_assessment_risk(5.0) == "low"
    assert classify_assessment_risk(0.0) == "healthy"
