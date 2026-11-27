from typing import Literal
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.api.deps import get_auth_context
from app.core.config import get_settings
from app.services.audit_service import record_audit_log

router = APIRouter(
    prefix="/findings",
    tags=["Findings Management"],
)

FindingStatus = Literal[
    "open",
    "confirmed",
    "false_positive",
    "resolved",
    "accepted_risk",
    "reopened",
]

FindingSeverity = Literal[
    "critical",
    "high",
    "medium",
    "low",
    "informational",
]


class FindingStatusUpdate(BaseModel):
    organization_id: UUID
    status: FindingStatus
    justification: str | None = Field(default=None, max_length=500)


def get_headers(context: dict, settings):
    return {
        "apikey": settings.supabase_key,
        "Authorization": f"Bearer {context['access_token']}",
        "Content-Type": "application/json",
        "Prefer": "return=representation",
    }


async def db_request(
    client: httpx.AsyncClient,
    method: str,
    table: str,
    headers: dict,
    params: dict | None = None,
    payload: dict | list | None = None,
):
    settings = get_settings()
    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/{table}"

    try:
        response = await client.request(
            method=method,
            url=url,
            headers=headers,
            params=params,
            json=payload,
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
            detail=f"The database operation could not be completed: {response.text[:200]}",
        )

    if response.content:
        return response.json()

    return []


@router.get("/")
async def list_findings(
    organization_id: UUID = Query(...),
    target_id: UUID | None = Query(default=None),
    assessment_id: UUID | None = Query(default=None),
    severity: FindingSeverity | None = Query(default=None),
    status: FindingStatus | None = Query(default=None),
    rule_id: str | None = Query(default=None, min_length=1, max_length=100),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    context: dict = Depends(get_auth_context),
):
    """List organization findings with full filtering and lifecycle states."""
    settings = get_settings()
    headers = get_headers(context, settings)

    params = {
        "select": "*",
        "organization_id": f"eq.{organization_id}",
        "order": "created_at.desc",
        "limit": limit,
        "offset": offset,
    }

    if target_id:
        params["target_id"] = f"eq.{target_id}"

    if assessment_id:
        params["assessment_id"] = f"eq.{assessment_id}"

    if severity:
        params["severity"] = f"eq.{severity}"

    if status:
        params["status"] = f"eq.{status}"

    if rule_id:
        params["rule_id"] = f"eq.{rule_id}"

    if search:
        params["title"] = f"ilike.*{search}*"

    async with httpx.AsyncClient(timeout=20.0) as client:
        findings = await db_request(
            client,
            "GET",
            "api_security_findings",
            headers,
            params,
        )

    return {
        "success": True,
        "count": len(findings),
        "limit": limit,
        "offset": offset,
        "findings": findings,
    }


@router.get("/{finding_id}")
async def get_finding(
    finding_id: UUID,
    organization_id: UUID = Query(...),
    context: dict = Depends(get_auth_context),
):
    """Retrieve detailed vulnerability record with occurrence history and correlation metadata."""
    settings = get_settings()
    headers = get_headers(context, settings)

    params = {
        "select": "*",
        "id": f"eq.{finding_id}",
        "organization_id": f"eq.{organization_id}",
        "limit": 1,
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        findings = await db_request(
            client,
            "GET",
            "api_security_findings",
            headers,
            params,
        )

        if not findings:
            raise HTTPException(
                status_code=404,
                detail="Finding not found.",
            )

        finding = findings[0]

        # Fetch historical occurrences for complete detection timeline
        occ_params = {
            "select": "*",
            "finding_id": f"eq.{finding_id}",
            "order": "detected_at.desc",
            "limit": 50,
        }
        try:
            occurrences = await db_request(
                client,
                "GET",
                "api_security_finding_occurrences",
                headers,
                occ_params,
            )
            finding["occurrences"] = occurrences
        except Exception:
            finding["occurrences"] = []

    return {
        "success": True,
        "finding": finding,
    }


@router.get("/{finding_id}/occurrences")
async def get_finding_occurrences(
    finding_id: UUID,
    organization_id: UUID = Query(...),
    context: dict = Depends(get_auth_context),
):
    """Retrieve assessment occurrence history for a specific finding."""
    settings = get_settings()
    headers = get_headers(context, settings)

    params = {
        "select": "*",
        "finding_id": f"eq.{finding_id}",
        "organization_id": f"eq.{organization_id}",
        "order": "detected_at.desc",
        "limit": 100,
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        try:
            occurrences = await db_request(
                client,
                "GET",
                "api_security_finding_occurrences",
                headers,
                params,
            )
        except Exception:
            occurrences = []

    return {
        "success": True,
        "finding_id": str(finding_id),
        "count": len(occurrences),
        "occurrences": occurrences,
    }


@router.patch("/{finding_id}/status")
async def update_finding_status(
    finding_id: UUID,
    request: FindingStatusUpdate,
    context: dict = Depends(get_auth_context),
):
    """
    Update finding lifecycle state (open, confirmed, false_positive, resolved, accepted_risk, reopened).
    Emits an immutable audit log record.
    """
    settings = get_settings()
    headers = get_headers(context, settings)
    user_id = context["user"]["id"]
    access_token = context["access_token"]

    params = {
        "id": f"eq.{finding_id}",
        "organization_id": f"eq.{request.organization_id}",
        "select": "*",
    }

    # Fetch current finding first to record previous status
    async with httpx.AsyncClient(timeout=20.0) as client:
        existing = await db_request(
            client,
            "GET",
            "api_security_findings",
            headers,
            {"id": f"eq.{finding_id}", "organization_id": f"eq.{request.organization_id}", "limit": 1},
        )
        if not existing:
            raise HTTPException(status_code=404, detail="Finding not found.")

        old_status = existing[0].get("status")

        payload = {
            "status": request.status,
        }

        updated = await db_request(
            client,
            "PATCH",
            "api_security_findings",
            headers,
            params,
            payload,
        )

        if not updated:
            raise HTTPException(
                status_code=404,
                detail="Finding not found or permission denied.",
            )

        updated_finding = updated[0]

        # Audit log
        await record_audit_log(
            client=client,
            access_token=access_token,
            organization_id=request.organization_id,
            actor_id=user_id,
            action="finding.status_updated",
            resource_type="finding",
            resource_id=finding_id,
            metadata={
                "previous_status": old_status,
                "new_status": request.status,
                "justification": request.justification,
                "rule_id": updated_finding.get("rule_id"),
                "title": updated_finding.get("title"),
            },
        )

    return {
        "success": True,
        "message": f"Finding status updated from '{old_status}' to '{request.status}'.",
        "finding": updated_finding,
    }
