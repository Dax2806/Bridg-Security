import logging
from typing import Any
from uuid import UUID

import httpx

from app.core.config import get_settings

logger = logging.getLogger("bridg.audit")


async def record_audit_log(
    client: httpx.AsyncClient,
    access_token: str,
    organization_id: str | UUID,
    actor_id: str | UUID,
    action: str,
    resource_type: str | None = None,
    resource_id: str | UUID | None = None,
    metadata: dict[str, Any] | None = None,
) -> bool:
    """
    Record an immutable audit event in Supabase audit_logs.
    Uses authenticated user context and adheres to organization boundaries.
    """
    settings = get_settings()
    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/audit_logs"

    headers = {
        "apikey": settings.supabase_key,
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json",
        "Prefer": "return=minimal",
    }

    payload = {
        "organization_id": str(organization_id),
        "actor_id": str(actor_id),
        "action": action,
        "resource_type": resource_type,
        "resource_id": str(resource_id) if resource_id else None,
        "metadata": metadata or {},
    }

    try:
        response = await client.post(
            url,
            headers=headers,
            json=payload,
            timeout=10.0,
        )

        if response.status_code >= 400:
            # Fallback to RPC if direct INSERT policy is not active
            rpc_url = f"{settings.supabase_url.rstrip('/')}/rest/v1/rpc/log_audit_event"
            rpc_response = await client.post(
                rpc_url,
                headers=headers,
                json={
                    "_organization_id": str(organization_id),
                    "_action": action,
                    "_resource_type": resource_type,
                    "_resource_id": str(resource_id) if resource_id else None,
                    "_metadata": metadata or {},
                },
                timeout=10.0,
            )
            if rpc_response.status_code >= 400:
                logger.warning(
                    f"Audit log recording returned {response.status_code} and RPC {rpc_response.status_code} for action {action}"
                )
                return False

        return True

    except Exception as exc:
        logger.error(f"Failed to record audit log for action {action}: {exc}")
        return False
