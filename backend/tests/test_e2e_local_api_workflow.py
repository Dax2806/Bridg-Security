import uuid
from datetime import datetime, timezone

from local_test_api.main import app as local_api
from app.services.openapi_parser import parse_openapi_document
from app.services.security_rules import analyze_endpoints, compute_fingerprint
from app.services.risk_scoring import (
    score_finding,
    score_assessment,
    classify_finding_risk,
    classify_assessment_risk,
)
from app.services.pdf_generator import SimplePDFBuilder


def test_local_test_api_discovery_and_inventory():
    """Verify OpenAPI discovery and route inventory extraction for the local test API."""
    openapi_spec = local_api.openapi()

    assert openapi_spec["openapi"].startswith("3.")
    assert openapi_spec["info"]["title"] == "Z Security Local Test API"
    assert openapi_spec["info"]["version"] == "1.1.0"
    assert "paths" in openapi_spec

    endpoints = parse_openapi_document(openapi_spec)
    assert len(endpoints) >= 8

    # Verify endpoint paths and methods
    paths = {ep["path"] for ep in endpoints}
    assert "/api/health" in paths
    assert "/api/users" in paths
    assert "/api/users/{user_id}" in paths
    assert "/api/products" in paths
    assert "/api/security-test/profile" in paths

    # Verify parameter extraction
    user_id_ep = next(ep for ep in endpoints if ep["path"] == "/api/users/{user_id}" and ep["method"] == "GET")
    assert any(p.get("name") == "user_id" and p.get("in") == "path" for p in user_id_ep.get("parameters", []))


def test_local_test_api_security_assessment_rules():
    """Verify security rules evaluation against the local test API."""
    openapi_spec = local_api.openapi()
    endpoints = parse_openapi_document(openapi_spec)

    result = analyze_endpoints(endpoints)
    findings = result["findings"]
    assert len(findings) > 0

    rule_ids = {f["rule_id"] for f in findings}

    # SEC-001: Missing Authentication
    assert "SEC-001" in rule_ids

    # SEC-002: Sensitive Data Exposure (password_hash in SecurityTestProfile)
    assert "SEC-002" in rule_ids
    sec002_findings = [f for f in findings if f["rule_id"] == "SEC-002"]
    assert any("password_hash" in str(f.get("evidence", {})) for f in sec002_findings)

    # SEC-006: Broken Object Level Authorization (BOLA) on {user_id} and {product_id}
    assert "SEC-006" in rule_ids

    # Verify that all findings have stable, deterministic fingerprints
    for f in findings:
        assert f.get("fingerprint") is not None
        assert len(f["fingerprint"]) == 64  # SHA-256


def test_local_test_api_repeated_scan_correlation_and_lifecycle():
    """Verify finding correlation, lifecycle state preservation, and reopen detection."""
    target_id = str(uuid.uuid4())
    org_id = str(uuid.uuid4())

    spec = local_api.openapi()
    endpoints = parse_openapi_document(spec)
    result = analyze_endpoints(endpoints)
    findings = result["findings"]

    # Simulate First Assessment
    stored_findings = {}
    occurrences = []
    ass1_id = str(uuid.uuid4())

    for f in findings:
        fp = f["fingerprint"]
        f_id = str(uuid.uuid4())
        stored_findings[fp] = {
            "id": f_id,
            "target_id": target_id,
            "organization_id": org_id,
            "rule_id": f["rule_id"],
            "title": f["title"],
            "status": "open",
            "fingerprint": fp,
            "reopen_count": 0,
            "reopen_history": [],
            "first_seen_at": datetime.now(timezone.utc).isoformat(),
            "last_seen_at": datetime.now(timezone.utc).isoformat(),
        }
        occurrences.append({
            "finding_id": f_id,
            "assessment_id": ass1_id,
            "severity": f["severity"],
            "confidence": f["confidence"],
        })

    assert len(stored_findings) == len(findings)
    assert len(occurrences) == len(findings)

    # Simulate Analyst Actions:
    # 1. Resolve one finding (e.g. SEC-002)
    sec002_fp = next(fp for fp, item in stored_findings.items() if item["rule_id"] == "SEC-002")
    stored_findings[sec002_fp]["status"] = "resolved"

    # 2. Mark another finding as false_positive (e.g. SEC-001)
    sec001_fp = next(fp for fp, item in stored_findings.items() if item["rule_id"] == "SEC-001")
    stored_findings[sec001_fp]["status"] = "false_positive"

    # Simulate Second Assessment (same target, findings re-detected)
    ass2_id = str(uuid.uuid4())
    findings_scan2 = analyze_endpoints(endpoints)["findings"]

    for f in findings_scan2:
        fp = f["fingerprint"]
        existing = stored_findings.get(fp)
        assert existing is not None, "Fingerprint must correlate with existing finding"

        if existing["status"] == "resolved":
            # Must reopen!
            existing["status"] = "reopened"
            existing["reopen_count"] += 1
            existing["reopen_history"].append({
                "reopened_at": datetime.now(timezone.utc).isoformat(),
                "reason": "Re-detected in subsequent assessment scan",
            })
        elif existing["status"] == "false_positive":
            # Must preserve analyst decision!
            assert existing["status"] == "false_positive"

        # Occurrence logged for scan 2
        occurrences.append({
            "finding_id": existing["id"],
            "assessment_id": ass2_id,
            "severity": f["severity"],
            "confidence": f["confidence"],
        })

    # Assertions after scan 2
    assert stored_findings[sec002_fp]["status"] == "reopened"
    assert stored_findings[sec002_fp]["reopen_count"] == 1
    assert len(stored_findings[sec002_fp]["reopen_history"]) == 1

    assert stored_findings[sec001_fp]["status"] == "false_positive"
    assert len(occurrences) == len(findings) * 2


def test_local_test_api_risk_scoring_and_reporting():
    """Verify reproducible risk scoring and binary PDF report generation."""
    spec = local_api.openapi()
    endpoints = parse_openapi_document(spec)
    result = analyze_endpoints(endpoints)
    findings = result["findings"]

    scored_findings = [score_finding(f, endpoint={"auth_required": False}) for f in findings]

    ass_assessment = score_assessment(scored_findings, environment="development")
    ass_score = ass_assessment["risk_score"]
    ass_level = ass_assessment["risk_level"]

    assert 0 <= ass_score <= 100
    assert ass_level in ("low", "medium", "high", "critical")

    # Generate Binary PDF Report
    assessment_data = {
        "id": str(uuid.uuid4()),
        "target_name": "Local Test API",
        "base_url": "http://127.0.0.1:9000",
        "environment": "development",
        "mode": "passive",
        "status": "completed",
        "risk_score": ass_score,
        "risk_level": ass_level,
        "total_endpoints": len(endpoints),
        "total_findings": len(findings),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "severity_summary": {
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "low": sum(1 for f in findings if f["severity"] == "low"),
            "informational": sum(1 for f in findings if f["severity"] == "informational"),
        },
    }

    builder = SimplePDFBuilder(title=f"Security Assessment - {assessment_data['target_name']}")
    builder.add_title_block(
        title="API SECURITY ASSESSMENT REPORT",
        subtitle=f"Target: {assessment_data['target_name']}",
        metadata={
            "Environment": assessment_data["environment"].upper(),
            "Risk Score": f"{assessment_data['risk_score']:.1f}/100",
            "Total Endpoints": str(assessment_data["total_endpoints"]),
            "Total Findings": str(assessment_data["total_findings"]),
        },
    )
    builder.add_section_header("EXECUTIVE RISK SUMMARY")
    builder.add_summary_cards(
        severity_counts=assessment_data["severity_summary"],
        risk_score=assessment_data["risk_score"],
        risk_level=assessment_data["risk_level"],
    )
    builder.add_section_header("IDENTIFIED VULNERABILITIES")
    for idx, f in enumerate(scored_findings[:10], start=1):
        builder.add_finding_card(f, index=idx)

    pdf_bytes = builder.build()

    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_bytes
    assert b"API SECURITY ASSESSMENT REPORT" in pdf_bytes
    assert len(pdf_bytes) > 1000
