import csv
import io
from datetime import datetime, timezone
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Response

from app.api.deps import get_auth_context
from app.core.config import get_settings
from app.services.audit_service import record_audit_log
from app.services.pdf_generator import SimplePDFBuilder

router = APIRouter(
    prefix="/reports",
    tags=["Reports & Exports"],
)


def get_headers(context: dict, settings):
    return {
        "apikey": settings.supabase_key,
        "Authorization": f"Bearer {context['access_token']}",
        "Content-Type": "application/json",
    }


async def fetch_db(client, url, headers, params):
    resp = await client.get(url, headers=headers, params=params)
    if resp.status_code >= 400:
        return []
    return resp.json() if resp.content else []


@router.get("/assessment/{assessment_id}/pdf")
async def generate_assessment_pdf_report(
    assessment_id: UUID,
    organization_id: UUID = Query(...),
    context: dict = Depends(get_auth_context),
):
    """Generate a PDF assessment report for download."""
    settings = get_settings()
    headers = get_headers(context, settings)
    user_id = context["user"]["id"]
    access_token = context["access_token"]
    base_url = settings.supabase_url.rstrip("/")

    async with httpx.AsyncClient(timeout=30.0) as client:
        # 1. Fetch assessment
        assessments = await fetch_db(
            client,
            f"{base_url}/rest/v1/api_security_assessments",
            headers,
            {"id": f"eq.{assessment_id}", "organization_id": f"eq.{organization_id}", "limit": 1},
        )
        if not assessments:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        assessment = assessments[0]

        # 2. Fetch target
        targets = await fetch_db(
            client,
            f"{base_url}/rest/v1/api_targets",
            headers,
            {"id": f"eq.{assessment['target_id']}", "limit": 1},
        )
        target = targets[0] if targets else {"name": "Unknown Target", "base_url": "N/A", "environment": "N/A"}

        # 3. Fetch findings
        findings = await fetch_db(
            client,
            f"{base_url}/rest/v1/api_security_findings",
            headers,
            {"assessment_id": f"eq.{assessment_id}", "order": "created_at.desc", "limit": 500},
        )

        # 4. Fetch organization
        orgs = await fetch_db(
            client,
            f"{base_url}/rest/v1/organizations",
            headers,
            {"id": f"eq.{organization_id}", "limit": 1},
        )
        org_name = orgs[0]["name"] if orgs else "Organization"

        # Build PDF
        builder = SimplePDFBuilder(title=f"Security Assessment - {target['name']}")
        builder.add_title_block(
            title="API SECURITY ASSESSMENT REPORT",
            subtitle=f"Target: {target['name']} ({target.get('base_url', '')})",
            metadata={
                "Organization": org_name,
                "Environment": target.get("environment", "staging").upper(),
                "Completed At": str(assessment.get("completed_at") or assessment.get("created_at"))[:10],
                "Endpoints": str(assessment.get("total_endpoints", 0)),
            },
        )

        builder.add_section_header("EXECUTIVE RISK SUMMARY")
        severity_summary = assessment.get("severity_summary") or {}
        builder.add_summary_cards(
            severity_counts=severity_summary,
            risk_score=float(assessment.get("risk_score") or 0),
            risk_level=assessment.get("risk_level") or "healthy",
        )

        builder.add_section_header(f"VULNERABILITY FINDINGS ({len(findings)})")
        for idx, finding in enumerate(findings):
            builder.add_finding_card(finding, idx + 1)

        pdf_bytes = builder.build()

        # Audit log
        await record_audit_log(
            client=client,
            access_token=access_token,
            organization_id=organization_id,
            actor_id=user_id,
            action="report.generated",
            resource_type="assessment_report",
            resource_id=assessment_id,
            metadata={"format": "pdf", "target_name": target["name"]},
        )

        filename = f"bridg-security-assessment-{str(assessment_id)[:8]}.pdf"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )


@router.get("/assessment/{assessment_id}/csv")
async def export_assessment_findings_csv(
    assessment_id: UUID,
    organization_id: UUID = Query(...),
    context: dict = Depends(get_auth_context),
):
    """Export assessment findings as a CSV file."""
    settings = get_settings()
    headers = get_headers(context, settings)
    base_url = settings.supabase_url.rstrip("/")

    async with httpx.AsyncClient(timeout=25.0) as client:
        findings = await fetch_db(
            client,
            f"{base_url}/rest/v1/api_security_findings",
            headers,
            {"assessment_id": f"eq.{assessment_id}", "organization_id": f"eq.{organization_id}", "limit": 1000},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Finding ID",
        "Rule ID",
        "Title",
        "Severity",
        "Confidence",
        "Risk Score",
        "Risk Level",
        "Status",
        "Remediation",
        "First Detected",
        "Last Detected",
    ])

    for f in findings:
        writer.writerow([
            f.get("id"),
            f.get("rule_id"),
            f.get("title"),
            f.get("severity"),
            f.get("confidence"),
            f.get("risk_score"),
            f.get("risk_level"),
            f.get("status"),
            f.get("remediation"),
            f.get("first_seen_at"),
            f.get("last_seen_at"),
        ])

    csv_data = output.getvalue()
    filename = f"bridg-findings-{str(assessment_id)[:8]}.csv"
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/target/{target_id}/inventory/csv")
async def export_target_inventory_csv(
    target_id: UUID,
    organization_id: UUID = Query(...),
    context: dict = Depends(get_auth_context),
):
    """Export API endpoint inventory as a CSV spreadsheet."""
    settings = get_settings()
    headers = get_headers(context, settings)
    base_url = settings.supabase_url.rstrip("/")

    async with httpx.AsyncClient(timeout=25.0) as client:
        endpoints = await fetch_db(
            client,
            f"{base_url}/rest/v1/api_endpoints",
            headers,
            {"target_id": f"eq.{target_id}", "organization_id": f"eq.{organization_id}", "limit": 2000},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Endpoint ID",
        "Method",
        "Path",
        "Summary",
        "Auth Required",
        "Tags",
        "Discovery Sources",
        "First Seen",
        "Last Seen",
    ])

    for ep in endpoints:
        writer.writerow([
            ep.get("id"),
            ep.get("method"),
            ep.get("path"),
            ep.get("summary") or "",
            ep.get("auth_required"),
            ",".join(ep.get("tags") or []),
            ",".join(ep.get("discovery_sources") or []),
            ep.get("first_seen_at"),
            ep.get("last_seen_at"),
        ])

    csv_data = output.getvalue()
    filename = f"bridg-inventory-{str(target_id)[:8]}.csv"
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/organization/{organization_id}/summary/pdf")
async def generate_org_summary_pdf(
    organization_id: UUID,
    context: dict = Depends(get_auth_context),
):
    """Generate Organization Security Executive Summary PDF."""
    settings = get_settings()
    headers = get_headers(context, settings)
    user_id = context["user"]["id"]
    access_token = context["access_token"]
    base_url = settings.supabase_url.rstrip("/")

    async with httpx.AsyncClient(timeout=30.0) as client:
        orgs = await fetch_db(client, f"{base_url}/rest/v1/organizations", headers, {"id": f"eq.{organization_id}", "limit": 1})
        org_name = orgs[0]["name"] if orgs else "Organization"

        targets = await fetch_db(client, f"{base_url}/rest/v1/api_targets", headers, {"organization_id": f"eq.{organization_id}", "limit": 100})
        endpoints = await fetch_db(client, f"{base_url}/rest/v1/api_endpoints", headers, {"organization_id": f"eq.{organization_id}", "limit": 5000})
        findings = await fetch_db(client, f"{base_url}/rest/v1/api_security_findings", headers, {"organization_id": f"eq.{organization_id}", "limit": 1000})

        sev_summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
        for f in findings:
            s = f.get("severity")
            if s in sev_summary:
                sev_summary[s] += 1

        builder = SimplePDFBuilder(title=f"Executive Security Posture - {org_name}")
        builder.add_title_block(
            title="EXECUTIVE API SECURITY POSTURE",
            subtitle=f"Portfolio Security Overview for {org_name}",
            metadata={
                "Organization": org_name,
                "API Targets": str(len(targets)),
                "Endpoints": str(len(endpoints)),
                "Date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            },
        )

        builder.add_section_header("ORGANIZATION RISK METRICS")
        builder.add_summary_cards(
            severity_counts=sev_summary,
            risk_score=float(min(100, (sev_summary["critical"] * 25 + sev_summary["high"] * 10 + sev_summary["medium"] * 3))),
            risk_level="high" if sev_summary["critical"] > 0 else "medium" if sev_summary["high"] > 0 else "low",
        )

        builder.add_section_header("ACTIVE VULNERABILITIES")
        for idx, f in enumerate(findings[:10]):
            builder.add_finding_card(f, idx + 1)

        pdf_bytes = builder.build()

        await record_audit_log(
            client=client,
            access_token=access_token,
            organization_id=organization_id,
            actor_id=user_id,
            action="report.generated",
            resource_type="executive_summary_report",
            resource_id=organization_id,
            metadata={"format": "pdf"},
        )

        filename = f"bridg-executive-summary-{str(organization_id)[:8]}.pdf"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
