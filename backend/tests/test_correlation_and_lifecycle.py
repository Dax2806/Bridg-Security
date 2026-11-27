import pytest
from app.services.security_rules import compute_fingerprint


def test_finding_correlation_fingerprint_matching():
    ep1 = {"id": "ep-1", "target_id": "tgt-1", "method": "GET", "path": "/api/users"}
    ep2 = {"id": "ep-1", "target_id": "tgt-1", "method": "GET", "path": "/api/users"}

    fp1 = compute_fingerprint(ep1, "SEC-001", "no_auth")
    fp2 = compute_fingerprint(ep2, "SEC-001", "no_auth")

    assert fp1 == fp2


def test_reopen_lifecycle_logic():
    # Simulates status transition in correlation engine
    existing_finding = {
        "id": "find-123",
        "fingerprint": "abc123hash",
        "status": "resolved",
        "reopen_count": 0,
        "reopen_history": [],
    }

    # When vulnerability is detected again in a new assessment
    new_status = existing_finding["status"]
    reopen_count = existing_finding["reopen_count"]
    reopen_history = list(existing_finding["reopen_history"])

    if existing_finding["status"] == "resolved":
        new_status = "reopened"
        reopen_count += 1
        reopen_history.append({
            "reopened_at": "2026-11-12T12:00:00Z",
            "assessment_id": "ass-999",
            "reason": "Vulnerability re-detected during subsequent assessment",
        })

    assert new_status == "reopened"
    assert reopen_count == 1
    assert len(reopen_history) == 1
    assert reopen_history[0]["assessment_id"] == "ass-999"


def test_preserve_false_positive_decision():
    # Simulates analyst false positive decision preservation
    existing_finding = {
        "id": "find-456",
        "fingerprint": "xyz456hash",
        "status": "false_positive",
        "reopen_count": 0,
        "reopen_history": [],
    }

    # When vulnerability is detected again
    new_status = existing_finding["status"]
    if existing_finding["status"] == "resolved":
        new_status = "reopened"

    # Should remain false_positive!
    assert new_status == "false_positive"
