import asyncio
from uuid import UUID
import httpx
from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.deps import get_auth_context
from app.core.config import get_settings
from app.models.target import TargetCreate, TargetUpdate
from app.services.audit_service import record_audit_log

router = APIRouter(prefix="/targets", tags=["API Targets"])


def supabase_headers(access_token: str, api_key: str, return_rep: bool = True):
    headers = {
        "apikey": api_key,
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json",
    }
    if return_rep:
        headers["Prefer"] = "return=representation"
    return headers


@router.post("/", status_code=201)
async def create_target(
    target: TargetCreate,
    context: dict = Depends(get_auth_context),
):
    """Register an authorized API target and record audit log."""
    settings = get_settings()
    user_id = context["user"]["id"]
    access_token = context["access_token"]

    payload = {
        "organization_id": str(target.organization_id),
        "name": target.name,
        "base_url": str(target.base_url).rstrip("/"),
        "environment": target.environment,
        "description": target.description,
        "authorization_confirmed": True,
        "status": "active",
        "created_by": user_id,
    }

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(
                f"{settings.supabase_url.rstrip('/')}/rest/v1/api_targets",
                headers=supabase_headers(access_token, settings.supabase_key),
                json=payload,
            )

            if response.status_code in (401, 403):
                raise HTTPException(
                    status_code=403,
                    detail="You do not have permission to register a target in this organization.",
                )

            if response.status_code == 409:
                raise HTTPException(
                    status_code=409,
                    detail="A target with this name already exists in your organization.",
                )

            if response.status_code >= 400:
                raise HTTPException(
                    status_code=400,
                    detail="Unable to register API target. Please verify the submitted details.",
                )

            data = response.json()
            if not data:
                raise HTTPException(
                    status_code=500,
                    detail="Target registration returned no record.",
                )

            created_target = data[0]

            # Audit log
            await record_audit_log(
                client=client,
                access_token=access_token,
                organization_id=target.organization_id,
                actor_id=user_id,
                action="target.created",
                resource_type="target",
                resource_id=created_target["id"],
                metadata={
                    "name": created_target["name"],
                    "base_url": created_target["base_url"],
                    "environment": created_target["environment"],
                },
            )

            return {
                "success": True,
                "message": "API target registered successfully.",
                "target": created_target,
            }

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable.",
        )


@router.get("/")
async def list_targets(
    organization_id: UUID | None = Query(default=None),
    context: dict = Depends(get_auth_context),
):
    """Retrieve API targets with aggregated metrics."""
    settings = get_settings()
    params = {
        "select": "*",
        "order": "created_at.desc",
    }
    if organization_id:
        params["organization_id"] = f"eq.{organization_id}"

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                f"{settings.supabase_url.rstrip('/')}/rest/v1/api_targets",
                headers=supabase_headers(
                    context["access_token"], settings.supabase_key, return_rep=False
                ),
                params=params,
            )

            if response.status_code >= 400:
                raise HTTPException(
                    status_code=400,
                    detail="Unable to retrieve API targets.",
                )

            targets = response.json()

            # Enforce live counts for each target
            if targets:
                ep_params = {"select": "id,target_id", "limit": 5000}
                ass_params = {
                    "select": "id,target_id,risk_score,risk_level,status,completed_at,created_at",
                    "status": "eq.completed",
                    "order": "completed_at.desc",
                    "limit": 1000,
                }
                if organization_id:
                    ep_params["organization_id"] = f"eq.{organization_id}"
                    ass_params["organization_id"] = f"eq.{organization_id}"

                # Fetch endpoints count
                ep_resp = await client.get(
                    f"{settings.supabase_url.rstrip('/')}/rest/v1/api_endpoints",
                    headers=supabase_headers(context["access_token"], settings.supabase_key, return_rep=False),
                    params=ep_params,
                )
                endpoints = ep_resp.json() if ep_resp.status_code == 200 else []
                ep_counts = {}
                for ep in endpoints:
                    tid = ep.get("target_id")
                    if tid:
                        ep_counts[tid] = ep_counts.get(tid, 0) + 1

                # Fetch latest completed assessment per target
                ass_resp = await client.get(
                    f"{settings.supabase_url.rstrip('/')}/rest/v1/api_security_assessments",
                    headers=supabase_headers(context["access_token"], settings.supabase_key, return_rep=False),
                    params=ass_params,
                )
                assessments = ass_resp.json() if ass_resp.status_code == 200 else []
                latest_by_target = {}
                for a in assessments:
                    tid = a.get("target_id")
                    if tid and tid not in latest_by_target:
                        latest_by_target[tid] = a

                for t in targets:
                    tid = t["id"]
                    t["endpoint_count"] = ep_counts.get(tid, 0)
                    latest_ass = latest_by_target.get(tid)
                    t["latest_assessment"] = latest_ass
                    t["risk_score"] = latest_ass.get("risk_score") if latest_ass else 0
                    t["risk_level"] = latest_ass.get("risk_level") if latest_ass else "healthy"

            return {
                "success": True,
                "targets": targets,
            }

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable.",
        )


@router.get("/{target_id}")
async def get_target(
    target_id: UUID,
    context: dict = Depends(get_auth_context),
):
    """Retrieve detailed API target overview including endpoint inventory count, latest assessment, and risk profile."""
    settings = get_settings()
    access_token = context["access_token"]

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            headers = supabase_headers(access_token, settings.supabase_key, return_rep=False)

            # 1. Fetch Target
            target_res = await client.get(
                f"{settings.supabase_url.rstrip('/')}/rest/v1/api_targets",
                headers=headers,
                params={"select": "*", "id": f"eq.{target_id}", "limit": 1},
            )

            if target_res.status_code >= 400:
                raise HTTPException(status_code=400, detail="Unable to retrieve target.")

            targets = target_res.json()
            if not targets:
                raise HTTPException(status_code=404, detail="API target not found.")

            target = targets[0]

            # 2. Fetch endpoints count
            ep_res = await client.get(
                f"{settings.supabase_url.rstrip('/')}/rest/v1/api_endpoints",
                headers=headers,
                params={"select": "id,method", "target_id": f"eq.{target_id}", "limit": 2000},
            )
            endpoints = ep_res.json() if ep_res.status_code == 200 else []
            methods_breakdown = {}
            for ep in endpoints:
                m = ep.get("method", "UNKNOWN")
                methods_breakdown[m] = methods_breakdown.get(m, 0) + 1

            # 3. Fetch latest assessments
            ass_res = await client.get(
                f"{settings.supabase_url.rstrip('/')}/rest/v1/api_security_assessments",
                headers=headers,
                params={
                    "select": "*",
                    "target_id": f"eq.{target_id}",
                    "order": "created_at.desc",
                    "limit": 5,
                },
            )
            assessments = ass_res.json() if ass_res.status_code == 200 else []
            latest_assessment = assessments[0] if assessments else None
            latest_completed = next(
                (a for a in assessments if a.get("status") == "completed"),
                None,
            )

            # 4. Fetch active findings count
            findings_res = await client.get(
                f"{settings.supabase_url.rstrip('/')}/rest/v1/api_security_findings",
                headers=headers,
                params={
                    "select": "id,severity,status",
                    "target_id": f"eq.{target_id}",
                    "limit": 1000,
                },
            )
            findings = findings_res.json() if findings_res.status_code == 200 else []
            severity_counts = {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "informational": 0,
            }
            open_count = 0
            for f in findings:
                sev = f.get("severity")
                st = f.get("status")
                if sev in severity_counts:
                    severity_counts[sev] += 1
                if st in ("open", "confirmed", "reopened"):
                    open_count += 1

            target["endpoint_count"] = len(endpoints)
            target["methods_breakdown"] = methods_breakdown
            target["latest_assessment"] = latest_assessment
            target["recent_assessments"] = assessments
            target["active_findings_count"] = open_count
            target["severity_distribution"] = severity_counts
            target["risk_score"] = (
                latest_completed.get("risk_score") if latest_completed else 0
            ) or 0
            target["risk_level"] = (
                latest_completed.get("risk_level") if latest_completed else "healthy"
            ) or "healthy"

            return {
                "success": True,
                "target": target,
            }

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable.",
        )


@router.patch("/{target_id}")
async def update_target(
    target_id: UUID,
    payload: TargetUpdate,
    context: dict = Depends(get_auth_context),
):
    """Update API target attributes (name, description, environment, status) with audit logging."""
    settings = get_settings()
    user_id = context["user"]["id"]
    access_token = context["access_token"]

    update_data = {k: v for k, v in payload.model_dump().items() if v is not None}
    if not update_data:
        raise HTTPException(status_code=400, detail="No valid update fields submitted.")

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            headers = supabase_headers(access_token, settings.supabase_key)
            response = await client.patch(
                f"{settings.supabase_url.rstrip('/')}/rest/v1/api_targets",
                headers=headers,
                params={"id": f"eq.{target_id}"},
                json=update_data,
            )

            if response.status_code in (401, 403):
                raise HTTPException(
                    status_code=403,
                    detail="You do not have permission to update this API target.",
                )

            if response.status_code >= 400:
                raise HTTPException(
                    status_code=400,
                    detail="Unable to update API target.",
                )

            data = response.json()
            if not data:
                raise HTTPException(status_code=404, detail="API target not found.")

            updated_target = data[0]

            # Audit log
            await record_audit_log(
                client=client,
                access_token=access_token,
                organization_id=updated_target["organization_id"],
                actor_id=user_id,
                action="target.updated",
                resource_type="target",
                resource_id=target_id,
                metadata=update_data,
            )

            return {
                "success": True,
                "message": "API target updated successfully.",
                "target": updated_target,
            }

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable.",
        )


@router.delete("/{target_id}")
async def delete_target(
    target_id: UUID,
    context: dict = Depends(get_auth_context),
):
    """Delete an API target with audit logging."""
    settings = get_settings()
    user_id = context["user"]["id"]
    access_token = context["access_token"]

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            headers = supabase_headers(access_token, settings.supabase_key)

            # First get target to verify organization and audit
            check_res = await client.get(
                f"{settings.supabase_url.rstrip('/')}/rest/v1/api_targets",
                headers=headers,
                params={"id": f"eq.{target_id}", "select": "id,organization_id,name", "limit": 1},
            )

            if check_res.status_code >= 400 or not check_res.json():
                raise HTTPException(status_code=404, detail="Target not found or access denied.")

            target_to_delete = check_res.json()[0]

            # Delete target
            del_res = await client.delete(
                f"{settings.supabase_url.rstrip('/')}/rest/v1/api_targets",
                headers=headers,
                params={"id": f"eq.{target_id}"},
            )

            if del_res.status_code in (401, 403):
                raise HTTPException(
                    status_code=403,
                    detail="You do not have permission to delete this target.",
                )

            if del_res.status_code >= 400:
                raise HTTPException(
                    status_code=400,
                    detail="Failed to delete API target.",
                )

            # Audit log
            await record_audit_log(
                client=client,
                access_token=access_token,
                organization_id=target_to_delete["organization_id"],
                actor_id=user_id,
                action="target.deleted",
                resource_type="target",
                resource_id=target_id,
                metadata={"name": target_to_delete["name"]},
            )

            return {
                "success": True,
                "message": f"Target '{target_to_delete['name']}' deleted successfully.",
            }

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable.",
        )
