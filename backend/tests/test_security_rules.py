import pytest
from app.services.security_rules import (
    analyze_endpoint,
    analyze_endpoints,
    compute_fingerprint,
    check_authentication,
    check_sensitive_response_data,
    check_sensitive_url_parameters,
    check_dangerous_methods,
    check_sensitive_paths,
    check_broken_object_level_auth,
    check_unrestricted_resource_consumption,
    check_broken_function_level_auth,
    check_ssrf_parameters,
    check_sensitive_business_flows,
    check_unsafe_api_consumption,
)


def test_fingerprint_stability():
    ep = {"id": "111", "target_id": "tgt-1", "method": "GET", "path": "/api/users"}
    fp1 = compute_fingerprint(ep, "SEC-001", "ctx1")
    fp2 = compute_fingerprint(ep, "SEC-001", "ctx1")
    fp3 = compute_fingerprint(ep, "SEC-002", "ctx1")

    assert fp1 == fp2
    assert fp1 != fp3
    assert len(fp1) == 64  # SHA-256


def test_sec001_missing_authentication():
    # Public endpoint without auth
    ep_unauth = {"id": "1", "target_id": "t1", "method": "GET", "path": "/api/billing", "auth_required": False}
    findings = check_authentication(ep_unauth)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC-001"
    assert findings[0]["severity"] == "medium"

    # Whitelisted path
    ep_health = {"id": "2", "target_id": "t1", "method": "GET", "path": "/health", "auth_required": False}
    assert len(check_authentication(ep_health)) == 0

    # Authenticated endpoint
    ep_auth = {"id": "3", "target_id": "t1", "method": "GET", "path": "/api/billing", "auth_required": True}
    assert len(check_authentication(ep_auth)) == 0


def test_sec002_sensitive_response_data():
    ep_sensitive = {
        "id": "1",
        "target_id": "t1",
        "method": "GET",
        "path": "/api/profile",
        "response_schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "password_hash": {"type": "string"},
                "credit_card": {"type": "string"},
            },
        },
    }
    findings = check_sensitive_response_data(ep_sensitive)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC-002"
    assert findings[0]["severity"] == "high"


def test_sec003_sensitive_url_parameters():
    ep = {
        "id": "1",
        "target_id": "t1",
        "method": "GET",
        "path": "/api/auth",
        "parameters": [
            {"name": "access_token", "in": "query"},
            {"name": "filter", "in": "query"},
        ],
    }
    findings = check_sensitive_url_parameters(ep)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC-003"


def test_sec004_dangerous_http_methods():
    ep_trace = {"id": "1", "target_id": "t1", "method": "TRACE", "path": "/api/test"}
    findings = check_dangerous_methods(ep_trace)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC-004"

    ep_get = {"id": "2", "target_id": "t1", "method": "GET", "path": "/api/test"}
    assert len(check_dangerous_methods(ep_get)) == 0


def test_sec005_sensitive_paths():
    ep_actuator = {"id": "1", "target_id": "t1", "method": "GET", "path": "/actuator/health"}
    findings = check_sensitive_paths(ep_actuator)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC-005"


def test_sec006_broken_object_level_auth():
    ep_bola = {
        "id": "1",
        "target_id": "t1",
        "method": "DELETE",
        "path": "/api/users/{user_id}",
        "auth_required": False,
    }
    findings = check_broken_object_level_auth(ep_bola)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC-006"
    assert findings[0]["severity"] == "critical"


def test_sec007_unrestricted_resource_consumption():
    ep_unpaginated = {
        "id": "1",
        "target_id": "t1",
        "method": "GET",
        "path": "/api/transactions",
        "parameters": [],
        "response_schema": {
            "type": "array",
            "items": {"type": "object", "properties": {"amount": {"type": "number"}}},
        },
    }
    findings = check_unrestricted_resource_consumption(ep_unpaginated)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC-007"


def test_sec008_broken_function_level_auth():
    ep_admin = {
        "id": "1",
        "target_id": "t1",
        "method": "POST",
        "path": "/api/admin/users",
        "auth_required": False,
    }
    findings = check_broken_function_level_auth(ep_admin)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC-008"
    assert findings[0]["severity"] == "critical"


def test_sec009_ssrf_parameters():
    ep_ssrf = {
        "id": "1",
        "target_id": "t1",
        "method": "POST",
        "path": "/api/webhooks/subscribe",
        "parameters": [
            {"name": "webhook_url", "in": "query"},
        ],
    }
    findings = check_ssrf_parameters(ep_ssrf)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC-009"


def test_sec010_sensitive_business_flows():
    ep_checkout = {
        "id": "1",
        "target_id": "t1",
        "method": "POST",
        "path": "/api/v1/checkout",
    }
    findings = check_sensitive_business_flows(ep_checkout)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC-010"


def test_sec011_unsafe_api_consumption():
    ep_webhook = {
        "id": "1",
        "target_id": "t1",
        "method": "POST",
        "path": "/api/github-webhook",
        "parameters": [],
    }
    findings = check_unsafe_api_consumption(ep_webhook)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC-011"


def test_analyze_endpoints_summary():
    endpoints = [
        {"id": "1", "target_id": "t1", "method": "GET", "path": "/api/users/{id}", "auth_required": False},
        {"id": "2", "target_id": "t1", "method": "TRACE", "path": "/api/test"},
    ]
    result = analyze_endpoints(endpoints)
    assert result["total_endpoints"] == 2
    assert result["total_findings"] >= 2
    assert "critical" in result["severity_summary"]
