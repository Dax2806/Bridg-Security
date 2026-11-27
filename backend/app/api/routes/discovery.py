
import logging
from datetime import datetime, timezone
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import get_auth_context
from app.core.config import get_settings
from app.services.audit_service import record_audit_log
from app.services.openapi_discovery import discover_openapi

logger = logging.getLogger("bridg.discovery")


router = APIRouter(
    prefix="/discovery",
    tags=["API Discovery"],
)


@router.post("/targets/{target_id}/openapi")
async def discover_target_openapi(
    target_id: UUID,
    context: dict = Depends(get_auth_context),
):
    settings = get_settings()

    user = context["user"]
    access_token = context["access_token"]

    supabase_url = settings.supabase_url.rstrip("/")

    headers = {
        "apikey": settings.supabase_key,
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json",
    }

    # 1. Retrieve the registered target
    async with httpx.AsyncClient(timeout=15.0) as client:
        target_response = await client.get(
            f"{supabase_url}/rest/v1/api_targets",
            headers=headers,
            params={
                "id": f"eq.{target_id}",
                "select": (
                    "id,organization_id,name,base_url,"
                    "authorization_confirmed"
                ),
            },
        )

    if target_response.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail="Unable to retrieve API target.",
        )

    targets = target_response.json()

    if not targets:
        raise HTTPException(
            status_code=404,
            detail="API target not found or access denied.",
        )

    target = targets[0]

    # 2. Verify authorization confirmation
    if target.get("authorization_confirmed") is not True:
        raise HTTPException(
            status_code=403,
            detail="Authorization confirmation is required.",
        )

    # 3. Allow only the designated local test API in development
    target_url = str(target["base_url"]).rstrip("/")

    allow_localhost = (
        settings.app_env == "development"
        and target_url in ("http://127.0.0.1:9000", "http://localhost:9000")
    )

    # 4. Run OpenAPI discovery
    try:
        result = await discover_openapi(
            target_url,
            allow_localhost=allow_localhost,
        )
    except Exception as exc:
        logger.error("OpenAPI discovery exception: %s", exc)
        raise HTTPException(
            status_code=500,
            detail="OpenAPI discovery encountered an internal error.",
        )

    if not result.success:
        return {
            "success": False,
            "message": "No valid OpenAPI specification was discovered.",
            "target_id": str(target_id),
            "attempts": result.attempts,
            "endpoints_discovered": 0,
            "endpoints_saved": 0,
        }

    # 5. Retrieve existing endpoint inventory
    async with httpx.AsyncClient(timeout=20.0) as client:
        existing_response = await client.get(
            f"{supabase_url}/rest/v1/api_endpoints",
            headers=headers,
            params={
                "target_id": f"eq.{target_id}",
                "select": "id,method,path,first_seen_at",
            },
        )

    if existing_response.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail="Unable to retrieve existing endpoint inventory.",
        )

    existing_endpoints = existing_response.json()

    existing_map = {
        (item["method"], item["path"]): item
        for item in existing_endpoints
    }

    # 6. Prepare endpoint records
    now = datetime.now(timezone.utc).isoformat()

    endpoint_payloads = []

    for endpoint in result.endpoints:
        method = endpoint["method"].upper()
        path = endpoint["path"]

        existing = existing_map.get((method, path))

        payload = {
            "organization_id": target["organization_id"],
            "target_id": str(target_id),
            "path": path,
            "method": method,
            "operation_id": endpoint.get("operation_id"),
            "summary": endpoint.get("summary"),
            "description": endpoint.get("description"),
            "tags": endpoint.get("tags", []),
            "parameters": endpoint.get("parameters", []),
            "request_schema": endpoint.get("request_schema"),
            "response_schema": endpoint.get("response_schema"),
            "auth_required": endpoint.get("auth_required"),
            "discovery_sources": ["openapi"],
            "first_seen_at": (
                existing["first_seen_at"] if existing else now
            ),
            "last_seen_at": now,
            "updated_at": now,
        }

        if not existing:
            payload["created_by"] = user["id"]

        endpoint_payloads.append(payload)

    # 7. Save endpoints using Supabase upsert
    saved_count = 0

    async with httpx.AsyncClient(timeout=30.0) as client:
        for payload in endpoint_payloads:
            save_response = await client.post(
                f"{supabase_url}/rest/v1/api_endpoints",
                headers={
                    **headers,
                    "Prefer": (
                        "resolution=merge-duplicates,"
                        "return=representation"
                    ),
                },
                params={
                    "on_conflict": "target_id,method,path"
                },
                json=payload,
            )

            if save_response.status_code not in (200, 201):
                raise HTTPException(
                    status_code=502,
                    detail={
                        "message": "Failed to save discovered endpoint.",
                        "endpoint": (
                            payload["method"] + " " + payload["path"]
                        ),
                        "database_error": save_response.text[:500],
                    },
                )

            saved_count += len(save_response.json())

    # 8. Record audit log
    async with httpx.AsyncClient(timeout=10.0) as client:
        await record_audit_log(
            client=client,
            access_token=access_token,
            organization_id=target["organization_id"],
            actor_id=user["id"],
            action="discovery.completed",
            resource_type="target",
            resource_id=target_id,
            metadata={
                "endpoints_discovered": len(result.endpoints),
                "endpoints_saved": saved_count,
                "target_name": target["name"],
            },
        )

    # 9. Return discovery summary
    return {
        "success": True,
        "message": "OpenAPI discovery completed successfully.",
        "target_id": str(target_id),
        "target_name": target["name"],
        "specification_url": result.specification_url,
        "specification_title": result.title,
        "specification_version": result.version,
        "specification_format": result.specification_format,
        "endpoints_discovered": len(result.endpoints),
        "endpoints_saved": saved_count,
        "endpoints": [
            {
                "method": endpoint["method"],
                "path": endpoint["path"],
                "summary": endpoint.get("summary"),
                "tags": endpoint.get("tags", []),
            }
            for endpoint in result.endpoints
        ],
    }
