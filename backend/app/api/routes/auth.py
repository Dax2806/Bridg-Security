import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.api.deps import get_auth_context, get_current_user
from app.core.config import get_settings

router = APIRouter(
    prefix="/auth",
    tags=["Authentication & Profiles"],
)


class ProfileUpdateRequest(BaseModel):
    full_name: str = Field(min_length=1, max_length=150)


@router.get("/me")
async def get_current_user_profile(user: dict = Depends(get_current_user)):
    return {
        "success": True,
        "user": {
            "id": user.get("id"),
            "email": user.get("email"),
            "role": user.get("role"),
            "user_metadata": user.get("user_metadata", {}),
        },
    }


@router.get("/profile")
async def get_user_profile(context: dict = Depends(get_auth_context)):
    settings = get_settings()
    user_id = context["user"]["id"]
    access_token = context["access_token"]
    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/profiles"

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(
                url,
                headers={
                    "apikey": settings.supabase_key,
                    "Authorization": f"Bearer {access_token}",
                },
                params={"id": f"eq.{user_id}", "limit": 1},
            )
            profile = resp.json()[0] if resp.status_code == 200 and resp.json() else {}
            return {
                "success": True,
                "profile": {
                    "id": user_id,
                    "email": context["user"].get("email"),
                    "full_name": profile.get("full_name") or context["user"].get("user_metadata", {}).get("full_name"),
                    "avatar_url": profile.get("avatar_url"),
                    "created_at": profile.get("created_at"),
                },
            }
    except Exception:
        return {
            "success": True,
            "profile": {
                "id": user_id,
                "email": context["user"].get("email"),
                "full_name": context["user"].get("user_metadata", {}).get("full_name"),
            },
        }


@router.patch("/profile")
async def update_user_profile(
    payload: ProfileUpdateRequest,
    context: dict = Depends(get_auth_context),
):
    settings = get_settings()
    user_id = context["user"]["id"]
    access_token = context["access_token"]
    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/profiles"

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.patch(
                url,
                headers={
                    "apikey": settings.supabase_key,
                    "Authorization": f"Bearer {access_token}",
                    "Content-Type": "application/json",
                    "Prefer": "return=representation",
                },
                params={"id": f"eq.{user_id}"},
                json={"full_name": payload.full_name},
            )
            if resp.status_code >= 400:
                raise HTTPException(status_code=400, detail="Failed to update profile.")

            return {
                "success": True,
                "message": "Profile updated successfully.",
                "profile": resp.json()[0] if resp.json() else {},
            }
    except httpx.RequestError:
        raise HTTPException(status_code=503, detail="Database service unavailable.")
