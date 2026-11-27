import pytest
from app.services.pdf_generator import SimplePDFBuilder, sanitize_text


def test_sanitize_text():
    assert sanitize_text("Hello (World) \\") == "Hello \\(World\\) \\\\"
    assert sanitize_text(None) == ""


def test_pdf_builder_generation():
    builder = SimplePDFBuilder(title="Test Bridg Security Report")
    builder.add_title_block(
        title="API SECURITY ASSESSMENT REPORT",
        subtitle="Target: Payments API",
        metadata={
            "Organization": "Acme Corp",
            "Environment": "PRODUCTION",
            "Date": "2026-11-12",
        },
    )
    builder.add_section_header("EXECUTIVE RISK SUMMARY")
    builder.add_summary_cards(
        severity_counts={"critical": 1, "high": 2, "medium": 3, "low": 0, "informational": 1},
        risk_score=78.5,
        risk_level="critical",
    )
    builder.add_section_header("FINDINGS")
    builder.add_finding_card(
        {
            "severity": "critical",
            "rule_id": "SEC-008",
            "title": "Admin endpoint lacks authentication",
            "description": "Administrative function exposed without authentication.",
            "remediation": "Enforce strict RBAC.",
            "status": "open",
        },
        index=1,
    )

    pdf_bytes = builder.build()
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_bytes
    assert len(pdf_bytes) > 500
