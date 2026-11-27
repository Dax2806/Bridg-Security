from typing import Literal
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.api.deps import get_auth_context
from app.core.config import get_settings
from app.services.assessment_service import (
    AssessmentServiceError,
    run_security_assessment,
)

router = APIRouter(
    prefix="/assessments",
    tags=["Security Assessments"],
)


class AssessmentRunRequest(BaseModel):
    organization_id: UUID
    assessment_config: dict = Field(default_factory=dict)


def supabase_headers(access_token: str, api_key: str):
    return {
        "apikey": api_key,
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json",
    }


async def database_request(
    client: httpx.AsyncClient,
    method: str,
    table: str,
    headers: dict,
    params: dict | None = None,
):
    settings = get_settings()
    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/{table}"

    try:
        response = await client.request(
            method=method,
            url=url,
            headers=headers,
            params=params,
        )
    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable.",
        )

    if response.status_code in (401, 403):
        raise HTTPException(
            status_code=403,
            detail="You do not have permission to access this resource.",
        )

    if response.status_code >= 400:
        raise HTTPException(
            status_code=502,
            detail=f"Unable to retrieve assessment data: {response.text[:200]}",
        )

    if response.content:
        return response.json()

    return None


@router.post("/targets/{target_id}/run")
async def start_security_assessment(
    target_id: UUID,
    request: AssessmentRunRequest,
    context: dict = Depends(get_auth_context),
):
    """
    Start an automated API security assessment (passive analysis + optional safe active probes).
    """
    try:
        result = await run_security_assessment(
            context=context,
            organization_id=str(request.organization_id),
            target_id=str(target_id),
            assessment_config=request.assessment_config,
        )
        return result
    except AssessmentServiceError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Unexpected security assessment error: {str(exc)}",
        )


@router.get("/")
async def list_assessments(
    organization_id: UUID = Query(...),
    target_id: UUID | None = Query(default=None),
    assessment_status: Literal[
        "pending",
        "running",
        "completed",
        "failed",
        "cancelled",
    ] | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    context: dict = Depends(get_auth_context),
):
    """Retrieve assessment history for an organization or specific target."""
    settings = get_settings()
    headers = supabase_headers(
        context["access_token"],
        settings.supabase_key,
    )

    params = {
        "select": "*",
        "organization_id": f"eq.{organization_id}",
        "order": "created_at.desc",
        "limit": limit,
        "offset": offset,
    }

    if target_id:
        params["target_id"] = f"eq.{target_id}"

    if assessment_status:
        params["status"] = f"eq.{assessment_status}"

    async with httpx.AsyncClient(timeout=20.0) as client:
        assessments = await database_request(
            client=client,
            method="GET",
            table="api_security_assessments",
            headers=headers,
            params=params,
        )

    return {
        "success": True,
        "count": len(assessments) if assessments else 0,
        "limit": limit,
        "offset": offset,
        "assessments": assessments or [],
    }


@router.get("/compare")
async def compare_assessments(
    base_id: UUID = Query(..., description="Initial baseline assessment ID"),
    compare_id: UUID = Query(..., description="Target assessment ID to compare against"),
    organization_id: UUID = Query(...),
    context: dict = Depends(get_auth_context),
):
    """
    Compare two assessments to evaluate security posture evolution over time:
    - New findings discovered
    - Persistent findings continuing across scans
    - Resolved findings no longer detected
    - Reopened findings
    - Risk score and inventory delta
    """
    settings = get_settings()
    headers = supabase_headers(
        context["access_token"],
        settings.supabase_key,
    )

    async with httpx.AsyncClient(timeout=25.0) as client:
        # Fetch base assessment
        base_res = await database_request(
            client=client,
            method="GET",
            table="api_security_assessments",
            headers=headers,
            params={"id": f"eq.{base_id}", "organization_id": f"eq.{organization_id}", "limit": 1},
        )
        # Fetch compare assessment
        comp_res = await database_request(
            client=client,
            method="GET",
            table="api_security_assessments",
            headers=headers,
            params={"id": f"eq.{compare_id}", "organization_id": f"eq.{organization_id}", "limit": 1},
        )

        if not base_res or not comp_res:
            raise HTTPException(
                status_code=404,
                detail="One or both assessments could not be found.",
            )

        base_assessment = base_res[0]
        compare_assessment = comp_res[0]

        # Fetch findings for base
        base_findings = await database_request(
            client=client,
            method="GET",
            table="api_security_findings",
            headers=headers,
            params={"assessment_id": f"eq.{base_id}", "limit": 500},
        ) or []

        # Fetch findings for compare
        comp_findings = await database_request(
            client=client,
            method="GET",
            table="api_security_findings",
            headers=headers,
            params={"assessment_id": f"eq.{compare_id}", "limit": 500},
        ) or []

        # Build fingerprint lookup
        base_map = {
            (f.get("fingerprint") or f.get("rule_id", "") + ":" + str(f.get("endpoint_id", ""))): f
            for f in base_findings
        }
        comp_map = {
            (f.get("fingerprint") or f.get("rule_id", "") + ":" + str(f.get("endpoint_id", ""))): f
            for f in comp_findings
        }

        new_findings = [f for key, f in comp_map.items() if key not in base_map]
        resolved_findings = [f for key, f in base_map.items() if key not in comp_map]
        persistent_findings = [f for key, f in comp_map.items() if key in base_map]
        reopened_findings = [f for f in comp_findings if f.get("status") == "reopened"]

        base_score = float(base_assessment.get("risk_score") or 0)
        comp_score = float(compare_assessment.get("risk_score") or 0)
        score_delta = round(comp_score - base_score, 2)

        base_endpoints = base_assessment.get("total_endpoints") or 0
        comp_endpoints = compare_assessment.get("total_endpoints") or 0
        endpoint_delta = comp_endpoints - base_endpoints

        return {
            "success": True,
            "base_assessment": base_assessment,
            "compare_assessment": compare_assessment,
            "metrics": {
                "risk_score_delta": score_delta,
                "endpoints_delta": endpoint_delta,
                "new_findings_count": len(new_findings),
                "resolved_findings_count": len(resolved_findings),
                "persistent_findings_count": len(persistent_findings),
                "reopened_findings_count": len(reopened_findings),
            },
            "new_findings": new_findings,
            "resolved_findings": resolved_findings,
            "persistent_findings": persistent_findings,
            "reopened_findings": reopened_findings,
        }


@router.get("/{assessment_id}")
async def get_assessment(
    assessment_id: UUID,
    context: dict = Depends(get_auth_context),
):
    """Retrieve a single assessment record."""
    settings = get_settings()
    headers = supabase_headers(
        context["access_token"],
        settings.supabase_key,
    )

    params = {
        "select": "*",
        "id": f"eq.{assessment_id}",
        "limit": 1,
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        assessments = await database_request(
            client=client,
            method="GET",
            table="api_security_assessments",
            headers=headers,
            params=params,
        )

    if not assessments:
        raise HTTPException(
            status_code=404,
            detail="Security assessment not found.",
        )

    return {
        "success": True,
        "assessment": assessments[0],
    }


@router.get("/{assessment_id}/findings")
async def get_assessment_findings(
    assessment_id: UUID,
    severity: Literal[
        "critical",
        "high",
        "medium",
        "low",
        "informational",
    ] | None = Query(default=None),
    finding_status: Literal[
        "open",
        "confirmed",
        "false_positive",
        "resolved",
        "accepted_risk",
        "reopened",
    ] | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    context: dict = Depends(get_auth_context),
):
    """Retrieve security findings for an assessment."""
    settings = get_settings()
    headers = supabase_headers(
        context["access_token"],
        settings.supabase_key,
    )

    params = {
        "select": "*",
        "assessment_id": f"eq.{assessment_id}",
        "order": "created_at.desc",
        "limit": limit,
        "offset": offset,
    }

    if severity:
        params["severity"] = f"eq.{severity}"

    if finding_status:
        params["status"] = f"eq.{finding_status}"

    async with httpx.AsyncClient(timeout=20.0) as client:
        findings = await database_request(
            client=client,
            method="GET",
            table="api_security_findings",
            headers=headers,
            params=params,
        )

    return {
        "success": True,
        "assessment_id": str(assessment_id),
        "count": len(findings) if findings else 0,
        "limit": limit,
        "offset": offset,
        "findings": findings or [],
    }
