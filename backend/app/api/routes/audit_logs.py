from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.deps import get_auth_context
from app.core.config import get_settings

router = APIRouter(
    prefix="/audit-logs",
    tags=["Audit Logs"],
)


def get_headers(context: dict, settings):
    return {
        "apikey": settings.supabase_key,
        "Authorization": f"Bearer {context['access_token']}",
        "Content-Type": "application/json",
    }


@router.get("/")
async def list_audit_logs(
    organization_id: UUID = Query(...),
    action: str | None = Query(default=None),
    actor_id: UUID | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    context: dict = Depends(get_auth_context),
):
    """Retrieve immutable audit logs for the organization."""
    settings = get_settings()
    headers = get_headers(context, settings)

    params = {
        "select": "*",
        "organization_id": f"eq.{organization_id}",
        "order": "created_at.desc",
        "limit": limit,
        "offset": offset,
    }

    if action:
        params["action"] = f"eq.{action}"

    if actor_id:
        params["actor_id"] = f"eq.{actor_id}"

    if resource_type:
        params["resource_type"] = f"eq.{resource_type}"

    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/audit_logs"

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            response = await client.get(
                url,
                headers=headers,
                params=params,
            )

        if response.status_code in (401, 403):
            raise HTTPException(
                status_code=403,
                detail="You do not have permission to view audit logs.",
            )

        if response.status_code >= 400:
            raise HTTPException(
                status_code=502,
                detail=f"Unable to retrieve audit logs: {response.text[:200]}",
            )

        logs = response.json() if response.content else []

        return {
            "success": True,
            "count": len(logs),
            "limit": limit,
            "offset": offset,
            "logs": logs,
        }

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable.",
        )
