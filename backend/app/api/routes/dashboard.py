import asyncio
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.deps import get_auth_context
from app.core.config import get_settings
from app.services.risk_scoring import calculate_organization_risk

router = APIRouter(
    prefix="/dashboard",
    tags=["Security Dashboard"],
)


def get_headers(context: dict, settings):
    return {
        "apikey": settings.supabase_key,
        "Authorization": f"Bearer {context['access_token']}",
        "Content-Type": "application/json",
    }


async def fetch_all(
    client: httpx.AsyncClient,
    settings,
    headers: dict,
    table: str,
    organization_id: UUID,
    select: str,
    extra_params: dict | None = None,
):
    """Fetch visible rows for an organization with pagination."""
    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/{table}"
    rows = []
    page_size = 1000

    while True:
        params = {
            "select": select,
            "organization_id": f"eq.{organization_id}",
            "limit": page_size,
            "offset": len(rows),
        }
        if extra_params:
            params.update(extra_params)

        try:
            response = await client.get(url, headers=headers, params=params)
        except httpx.RequestError:
            raise HTTPException(
                status_code=503,
                detail="Database service is currently unavailable.",
            )

        if response.status_code in (401, 403):
            raise HTTPException(
                status_code=403,
                detail="You do not have permission to access dashboard data.",
            )

        if response.status_code >= 400:
            raise HTTPException(
                status_code=502,
                detail=f"Unable to retrieve dashboard data from {table}.",
            )

        batch = response.json()
        rows.extend(batch)
        if len(batch) < page_size:
            break

    return rows


@router.get("/summary")
async def get_dashboard_summary(
    organization_id: UUID = Query(...),
    target_id: UUID | None = Query(default=None),
    environment: str | None = Query(default=None),
    context: dict = Depends(get_auth_context),
):
    """Return live, organization-scoped security dashboard analytics."""
    settings = get_settings()
    headers = get_headers(context, settings)

    target_filter = {"target_id": f"eq.{target_id}"} if target_id else {}

    async with httpx.AsyncClient(timeout=30.0) as client:
        targets, endpoints, findings, assessments = await asyncio.gather(
            fetch_all(
                client,
                settings,
                headers,
                "api_targets",
                organization_id,
                "id,name,base_url,environment,status,created_at",
            ),
            fetch_all(
                client,
                settings,
                headers,
                "api_endpoints",
                organization_id,
                "id,target_id,method,auth_required",
                extra_params=target_filter,
            ),
            fetch_all(
                client,
                settings,
                headers,
                "api_security_findings",
                organization_id,
                "id,target_id,assessment_id,rule_id,title,severity,"
                "confidence,status,risk_score,risk_level,reopen_count,created_at,updated_at",
                extra_params=target_filter,
            ),
            fetch_all(
                client,
                settings,
                headers,
                "api_security_assessments",
                organization_id,
                "id,target_id,status,total_endpoints,total_findings,"
                "severity_summary,risk_score,risk_level,created_at,completed_at",
                extra_params=target_filter,
            ),
        )

    # Filter targets if environment specified
    if environment:
        targets = [t for t in targets if t.get("environment") == environment]

    severity_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
    }

    status_counts = {
        "open": 0,
        "confirmed": 0,
        "false_positive": 0,
        "resolved": 0,
        "accepted_risk": 0,
        "reopened": 0,
    }

    risk_level_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "healthy": 0,
    }

    active_statuses = {"open", "confirmed", "reopened"}
    active_findings = []

    for finding in findings:
        severity = finding.get("severity")
        status = finding.get("status")
        risk_level = finding.get("risk_level")

        if severity in severity_counts:
            severity_counts[severity] += 1

        if status in status_counts:
            status_counts[status] += 1

        if risk_level in risk_level_counts:
            risk_level_counts[risk_level] += 1

        if status in active_statuses:
            active_findings.append(finding)

    # Completed assessments
    completed_assessments = [
        item for item in assessments if item.get("status") == "completed"
    ]
    completed_assessments.sort(
        key=lambda item: item.get("completed_at") or item.get("created_at") or "",
        reverse=True,
    )

    # Target risk distribution
    latest_by_target = {}
    for assessment in completed_assessments:
        tid = assessment.get("target_id")
        if tid and tid not in latest_by_target:
            latest_by_target[tid] = assessment

    target_risk_distribution = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "healthy": 0,
    }
    for ass in latest_by_target.values():
        lvl = ass.get("risk_level", "healthy")
        if lvl in target_risk_distribution:
            target_risk_distribution[lvl] += 1

    # Organization Risk Score
    org_risk = calculate_organization_risk(list(latest_by_target.values()))

    # Assessment risk trend
    risk_trends = [
        {
            "id": a["id"],
            "target_id": a["target_id"],
            "date": (a.get("completed_at") or a.get("created_at") or "")[:10],
            "risk_score": float(a.get("risk_score") or 0),
            "risk_level": a.get("risk_level", "healthy"),
            "findings_count": a.get("total_findings", 0),
        }
        for a in reversed(completed_assessments[:15])
    ]

    recent_findings = sorted(
        findings,
        key=lambda item: item.get("created_at") or "",
        reverse=True,
    )[:8]

    endpoint_methods = {}
    auth_breakdown = {"authenticated": 0, "unauthenticated": 0, "unspecified": 0}
    for endpoint in endpoints:
        method = endpoint.get("method") or "UNKNOWN"
        endpoint_methods[method] = endpoint_methods.get(method, 0) + 1

        auth_req = endpoint.get("auth_required")
        if auth_req is True:
            auth_breakdown["authenticated"] += 1
        elif auth_req is False:
            auth_breakdown["unauthenticated"] += 1
        else:
            auth_breakdown["unspecified"] += 1

    return {
        "success": True,
        "organization_id": str(organization_id),
        "summary": {
            "total_targets": len(targets),
            "total_endpoints": len(endpoints),
            "total_findings": len(findings),
            "active_findings": len(active_findings),
            "resolved_findings": status_counts.get("resolved", 0),
            "reopened_findings": status_counts.get("reopened", 0),
            "total_assessments": len(assessments),
            "completed_assessments": len(completed_assessments),
            "organization_risk_score": org_risk["risk_score"],
            "organization_risk_level": org_risk["risk_level"],
        },
        "severity_distribution": severity_counts,
        "status_distribution": status_counts,
        "risk_level_distribution": risk_level_counts,
        "target_risk_distribution": target_risk_distribution,
        "endpoint_methods": endpoint_methods,
        "auth_breakdown": auth_breakdown,
        "risk_trends": risk_trends,
        "latest_assessments": completed_assessments[:5],
        "recent_findings": recent_findings,
    }
