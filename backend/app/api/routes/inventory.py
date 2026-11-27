
import httpx

from uuid import UUID
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.deps import get_auth_context
from app.core.config import get_settings


router = APIRouter(tags=["API Inventory"])


# ---------------------------------------------------------
# SUPABASE HELPERS
# ---------------------------------------------------------

def supabase_headers(access_token: str, api_key: str):
    return {
        "apikey": api_key,
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json"
    }


async def fetch_endpoints(client, settings, headers, params):
    """Retrieve API endpoints from Supabase."""

    response = await client.get(
        f"{settings.supabase_url.rstrip('/')}/rest/v1/api_endpoints",
        headers=headers,
        params=params
    )

    if response.status_code in (401, 403):
        raise HTTPException(
            status_code=403,
            detail="You do not have permission to access these API endpoints."
        )

    if response.status_code >= 400:
        raise HTTPException(
            status_code=502,
            detail="Unable to retrieve API endpoints from database."
        )

    return response.json()


# ---------------------------------------------------------
# 1. LIST API ENDPOINTS
# ---------------------------------------------------------

@router.get("/endpoints/")
async def list_endpoints(
    organization_id: UUID | None = Query(default=None),
    target_id: UUID | None = Query(default=None),
    method: Literal[
        "GET", "POST", "PUT", "PATCH",
        "DELETE", "HEAD", "OPTIONS"
    ] | None = Query(default=None),
    path: str | None = Query(default=None),
    auth_required: bool | None = Query(default=None),
    search: str | None = Query(default=None),
    discovery_source: Literal[
        "openapi", "traffic", "crawler"
    ] | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    context: dict = Depends(get_auth_context)
):
    """Retrieve API endpoints with optional filters."""

    settings = get_settings()

    headers = supabase_headers(
        context["access_token"],
        settings.supabase_key
    )

    params = {
        "select": "*",
        "order": "created_at.desc",
        "limit": limit,
        "offset": offset
    }

    if organization_id:
        params["organization_id"] = f"eq.{organization_id}"

    if target_id:
        params["target_id"] = f"eq.{target_id}"

    if method:
        params["method"] = f"eq.{method}"

    if path:
        params["path"] = f"eq.{path}"

    if auth_required is not None:
        params["auth_required"] = f"eq.{str(auth_required).lower()}"

    if search:
        params["path"] = f"ilike.*{search}*"

    if discovery_source:
        params["discovery_sources"] = f"cs.{{{discovery_source}}}"

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:

            endpoints = await fetch_endpoints(
                client,
                settings,
                headers,
                params
            )

        return {
            "success": True,
            "count": len(endpoints),
            "limit": limit,
            "offset": offset,
            "endpoints": endpoints
        }

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable."
        )


# ---------------------------------------------------------
# 2. API INVENTORY STATISTICS
# IMPORTANT: Keep this route before /endpoints/{endpoint_id}
# ---------------------------------------------------------

@router.get("/endpoints/stats")
async def get_inventory_stats(
    organization_id: UUID | None = Query(default=None),
    target_id: UUID | None = Query(default=None),
    context: dict = Depends(get_auth_context)
):
    """Generate API inventory statistics."""

    settings = get_settings()

    headers = supabase_headers(
        context["access_token"],
        settings.supabase_key
    )

    params = {
        "select": "id,target_id,method,discovery_sources",
        "limit": 1000
    }

    if organization_id:
        params["organization_id"] = f"eq.{organization_id}"

    if target_id:
        params["target_id"] = f"eq.{target_id}"

    all_endpoints = []

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:

            while True:

                current_params = params.copy()
                current_params["offset"] = len(all_endpoints)

                batch = await fetch_endpoints(
                    client,
                    settings,
                    headers,
                    current_params
                )

                all_endpoints.extend(batch)

                if len(batch) < 1000:
                    break

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable."
        )

    method_counts = {}
    source_counts = {}
    unique_targets = set()

    for endpoint in all_endpoints:

        method_name = endpoint.get("method")

        if method_name:
            method_counts[method_name] = (
                method_counts.get(method_name, 0) + 1
            )

        endpoint_target = endpoint.get("target_id")

        if endpoint_target:
            unique_targets.add(endpoint_target)

        sources = endpoint.get("discovery_sources") or []

        for source in sources:
            source_counts[source] = (
                source_counts.get(source, 0) + 1
            )

    return {
        "success": True,
        "statistics": {
            "total_endpoints": len(all_endpoints),
            "total_targets_with_endpoints": len(unique_targets),
            "methods": method_counts,
            "discovery_sources": source_counts
        }
    }


# ---------------------------------------------------------
# 3. GET SINGLE ENDPOINT DETAILS
# ---------------------------------------------------------

@router.get("/endpoints/{endpoint_id}")
async def get_endpoint(
    endpoint_id: UUID,
    context: dict = Depends(get_auth_context)
):
    """Retrieve details of a single API endpoint."""

    settings = get_settings()

    headers = supabase_headers(
        context["access_token"],
        settings.supabase_key
    )

    params = {
        "select": "*",
        "id": f"eq.{endpoint_id}",
        "limit": 1
    }

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:

            endpoints = await fetch_endpoints(
                client,
                settings,
                headers,
                params
            )

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable."
        )

    if not endpoints:
        raise HTTPException(
            status_code=404,
            detail="API endpoint not found."
        )

    return {
        "success": True,
        "endpoint": endpoints[0]
    }


# ---------------------------------------------------------
# 4. GET ENDPOINTS FOR A SPECIFIC TARGET
# ---------------------------------------------------------

@router.get("/targets/{target_id}/endpoints")
async def get_target_endpoints(
    target_id: UUID,
    method: Literal[
        "GET", "POST", "PUT", "PATCH",
        "DELETE", "HEAD", "OPTIONS"
    ] | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    context: dict = Depends(get_auth_context)
):
    """Retrieve all discovered endpoints belonging to a target."""

    settings = get_settings()

    headers = supabase_headers(
        context["access_token"],
        settings.supabase_key
    )

    params = {
        "select": "*",
        "target_id": f"eq.{target_id}",
        "order": "created_at.desc",
        "limit": limit,
        "offset": offset
    }

    if method:
        params["method"] = f"eq.{method}"

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:

            endpoints = await fetch_endpoints(
                client,
                settings,
                headers,
                params
            )

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable."
        )

    return {
        "success": True,
        "target_id": str(target_id),
        "count": len(endpoints),
        "limit": limit,
        "offset": offset,
        "endpoints": endpoints
    }
