from typing import Literal
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.api.deps import get_auth_context
from app.core.config import get_settings
from app.models.organization import OrganizationCreate
from app.services.audit_service import record_audit_log

router = APIRouter(
    prefix="/organizations",
    tags=["Organizations"],
)

OrgRole = Literal["owner", "admin", "analyst", "auditor"]


class MemberAddRequest(BaseModel):
    user_id: UUID
    role: OrgRole = "analyst"


class MemberRoleUpdateRequest(BaseModel):
    role: OrgRole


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
async def create_organization(
    payload: OrganizationCreate,
    context: dict = Depends(get_auth_context),
):
    settings = get_settings()
    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/rpc/create_organization"
    user_id = context["user"]["id"]
    access_token = context["access_token"]

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(
                url,
                headers=supabase_headers(access_token, settings.supabase_key),
                json={"_name": payload.name, "_slug": payload.slug},
            )

            if response.status_code == 409:
                raise HTTPException(
                    status_code=409,
                    detail="An organization with this slug already exists",
                )

            if response.status_code >= 400:
                raise HTTPException(
                    status_code=400,
                    detail="Organization creation failed. Check the input and database constraints.",
                )

            org_id = response.json()

            # Audit log
            await record_audit_log(
                client=client,
                access_token=access_token,
                organization_id=org_id,
                actor_id=user_id,
                action="organization.created",
                resource_type="organization",
                resource_id=org_id,
                metadata={"name": payload.name, "slug": payload.slug},
            )

            return {
                "success": True,
                "message": "Organization created successfully",
                "organization_id": org_id,
            }

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable.",
        )


@router.get("/")
async def list_organizations(
    context: dict = Depends(get_auth_context),
):
    settings = get_settings()
    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/organizations"

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                url,
                headers=supabase_headers(
                    context["access_token"], settings.supabase_key, return_rep=False
                ),
                params={"select": "id,name,slug,created_at", "order": "created_at.desc"},
            )

            if response.status_code >= 400:
                raise HTTPException(
                    status_code=400,
                    detail="Unable to retrieve organizations",
                )

            return {
                "success": True,
                "organizations": response.json(),
            }

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable.",
        )


@router.get("/{organization_id}")
async def get_organization(
    organization_id: UUID,
    context: dict = Depends(get_auth_context),
):
    settings = get_settings()
    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/organizations"

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                url,
                headers=supabase_headers(
                    context["access_token"], settings.supabase_key, return_rep=False
                ),
                params={"id": f"eq.{organization_id}", "select": "*", "limit": 1},
            )

            if response.status_code >= 400 or not response.json():
                raise HTTPException(
                    status_code=404,
                    detail="Organization not found.",
                )

            return {
                "success": True,
                "organization": response.json()[0],
            }

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable.",
        )


@router.get("/{organization_id}/role")
async def get_user_org_role(
    organization_id: UUID,
    context: dict = Depends(get_auth_context),
):
    """Retrieve current user's assigned role in the given organization."""
    settings = get_settings()
    user_id = context["user"]["id"]
    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/organization_members"

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                url,
                headers=supabase_headers(
                    context["access_token"], settings.supabase_key, return_rep=False
                ),
                params={
                    "organization_id": f"eq.{organization_id}",
                    "user_id": f"eq.{user_id}",
                    "select": "role",
                    "limit": 1,
                },
            )

            if response.status_code >= 400 or not response.json():
                return {"success": True, "role": "analyst"}

            return {"success": True, "role": response.json()[0]["role"]}

    except httpx.RequestError:
        raise HTTPException(status_code=503, detail="Database service unavailable.")


@router.get("/{organization_id}/members")
async def list_organization_members(
    organization_id: UUID,
    context: dict = Depends(get_auth_context),
):
    settings = get_settings()
    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/organization_members"

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                url,
                headers=supabase_headers(
                    context["access_token"], settings.supabase_key, return_rep=False
                ),
                params={
                    "select": "id,user_id,role,created_at",
                    "organization_id": f"eq.{organization_id}",
                    "order": "created_at.asc",
                },
            )

            if response.status_code >= 400:
                raise HTTPException(
                    status_code=400,
                    detail="Unable to retrieve organization members",
                )

            members = response.json()

            # Attempt to join user profiles
            user_ids = [m["user_id"] for m in members]
            if user_ids:
                prof_resp = await client.get(
                    f"{settings.supabase_url.rstrip('/')}/rest/v1/profiles",
                    headers=supabase_headers(context["access_token"], settings.supabase_key, return_rep=False),
                    params={"select": "id,full_name,avatar_url", "limit": 100},
                )
                if prof_resp.status_code == 200:
                    prof_map = {p["id"]: p for p in prof_resp.json()}
                    for m in members:
                        m["profile"] = prof_map.get(m["user_id"], {})

            return {
                "success": True,
                "members": members,
            }

    except httpx.RequestError:
        raise HTTPException(
            status_code=503,
            detail="Database service is currently unavailable.",
        )


@router.patch("/{organization_id}/members/{target_user_id}")
async def update_member_role(
    organization_id: UUID,
    target_user_id: UUID,
    payload: MemberRoleUpdateRequest,
    context: dict = Depends(get_auth_context),
):
    """Update role for an organization member."""
    settings = get_settings()
    user_id = context["user"]["id"]
    access_token = context["access_token"]
    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/organization_members"

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            headers = supabase_headers(access_token, settings.supabase_key)
            response = await client.patch(
                url,
                headers=headers,
                params={
                    "organization_id": f"eq.{organization_id}",
                    "user_id": f"eq.{target_user_id}",
                },
                json={"role": payload.role},
            )

            if response.status_code in (401, 403):
                raise HTTPException(status_code=403, detail="Permission denied to update member roles.")

            if response.status_code >= 400:
                raise HTTPException(status_code=400, detail="Failed to update member role.")

            # Audit log
            await record_audit_log(
                client=client,
                access_token=access_token,
                organization_id=organization_id,
                actor_id=user_id,
                action="organization.member_role_updated",
                resource_type="organization_member",
                resource_id=target_user_id,
                metadata={"new_role": payload.role},
            )

            return {"success": True, "message": "Member role updated successfully."}

    except httpx.RequestError:
        raise HTTPException(status_code=503, detail="Database service unavailable.")
