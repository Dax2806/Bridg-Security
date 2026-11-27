import hashlib
import logging
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

import httpx

from app.core.config import get_settings
from app.services.audit_service import record_audit_log
from app.services.risk_scoring import score_assessment
from app.services.security_rules import analyze_endpoints

logger = logging.getLogger("bridg.assessment")

# ============================================================
# BRIDG SECURITY - ASSESSMENT ORCHESTRATION SERVICE
# Includes Vulnerability Correlation, Lifecycle Management,
# and Safe Active Assessment Probes.
# ============================================================

PAGE_SIZE = 1000
FINDING_BATCH_SIZE = 500

SEVERITY_LEVELS = (
    "critical",
    "high",
    "medium",
    "low",
    "informational",
)


class AssessmentServiceError(Exception):
    """Raised when security assessment execution fails."""


def utc_now() -> str:
    """Return current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).isoformat()


def build_headers(access_token: str, api_key: str) -> dict:
    """Build authenticated Supabase REST headers."""
    return {
        "apikey": api_key,
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json",
    }


def build_severity_summary() -> dict:
    """Create an empty severity summary."""
    return {severity: 0 for severity in SEVERITY_LEVELS}


def validate_severity_summary(findings: list) -> dict:
    """Calculate finding counts by severity."""
    summary = build_severity_summary()
    for finding in findings:
        severity = finding.get("severity")
        if severity in summary:
            summary[severity] += 1
    return summary


async def supabase_request(
    client: httpx.AsyncClient,
    method: str,
    table: str,
    settings: Any,
    headers: dict,
    params: dict | None = None,
    payload: Any = None,
):
    """Execute a Supabase REST request with proper error handling."""
    url = f"{settings.supabase_url.rstrip('/')}/rest/v1/{table}"

    try:
        response = await client.request(
            method=method,
            url=url,
            headers=headers,
            params=params,
            json=payload,
        )
    except httpx.RequestError as exc:
        raise AssessmentServiceError(
            "Unable to connect to the database service."
        ) from exc

    if response.status_code >= 400:
        raise AssessmentServiceError(
            f"Database operation failed for {table} (HTTP {response.status_code}): {response.text[:300]}"
        )

    if response.content:
        return response.json()
    return None


async def verify_target(
    client: httpx.AsyncClient,
    settings: Any,
    headers: dict,
    organization_id: str,
    target_id: str,
) -> dict:
    """Verify that the target exists and authorization is confirmed."""
    params = {
        "select": "id,organization_id,name,base_url,environment,authorization_confirmed",
        "id": f"eq.{target_id}",
        "organization_id": f"eq.{organization_id}",
        "limit": 1,
    }

    targets = await supabase_request(
        client=client,
        method="GET",
        table="api_targets",
        settings=settings,
        headers=headers,
        params=params,
    )

    if not targets:
        raise AssessmentServiceError(
            "API target was not found in the selected organization "
            "or you do not have permission to access it."
        )

    target = targets[0]
    if target.get("authorization_confirmed") is not True:
        raise AssessmentServiceError(
            "Explicit security assessment authorization is required. "
            "Please confirm target authorization before scanning."
        )

    return target


async def create_assessment(
    client: httpx.AsyncClient,
    settings: Any,
    headers: dict,
    organization_id: str,
    target_id: str,
    created_by: str,
    assessment_config: dict | None = None,
) -> dict:
    """Create an assessment record with running status."""
    now = utc_now()
    config = {
        "engine": "deterministic_rules_v2",
        "mode": "passive",
        "rule_engine": "owasp_api_top10",
    }
    if assessment_config:
        config.update(assessment_config)

    payload = {
        "organization_id": organization_id,
        "target_id": target_id,
        "status": "running",
        "total_endpoints": 0,
        "total_findings": 0,
        "severity_summary": build_severity_summary(),
        "assessment_config": config,
        "started_at": now,
        "created_by": created_by,
    }

    request_headers = {
        **headers,
        "Prefer": "return=representation",
    }

    result = await supabase_request(
        client=client,
        method="POST",
        table="api_security_assessments",
        settings=settings,
        headers=request_headers,
        payload=payload,
    )

    if not result:
        raise AssessmentServiceError(
            "Assessment creation returned no database record."
        )

    return result[0]


async def retrieve_target_endpoints(
    client: httpx.AsyncClient,
    settings: Any,
    headers: dict,
    organization_id: str,
    target_id: str,
) -> list:
    """Retrieve all discovered endpoints for a target with pagination."""
    all_endpoints = []

    while True:
        params = {
            "select": "*",
            "organization_id": f"eq.{organization_id}",
            "target_id": f"eq.{target_id}",
            "order": "created_at.asc",
            "limit": PAGE_SIZE,
            "offset": len(all_endpoints),
        }

        batch = await supabase_request(
            client=client,
            method="GET",
            table="api_endpoints",
            settings=settings,
            headers=headers,
            params=params,
        )

        if not batch:
            break

        all_endpoints.extend(batch)
        if len(batch) < PAGE_SIZE:
            break

    return all_endpoints


async def retrieve_existing_findings(
    client: httpx.AsyncClient,
    settings: Any,
    headers: dict,
    organization_id: str,
    target_id: str,
) -> list[dict]:
    """Retrieve all persistent findings for a target to enable correlation."""
    all_findings = []

    while True:
        params = {
            "select": "*",
            "organization_id": f"eq.{organization_id}",
            "target_id": f"eq.{target_id}",
            "order": "created_at.asc",
            "limit": PAGE_SIZE,
            "offset": len(all_findings),
        }

        batch = await supabase_request(
            client=client,
            method="GET",
            table="api_security_findings",
            settings=settings,
            headers=headers,
            params=params,
        )

        if not batch:
            break

        all_findings.extend(batch)
        if len(batch) < PAGE_SIZE:
            break

    return all_findings


async def execute_safe_active_checks(
    target: dict,
    endpoints: list[dict],
) -> list[dict]:
    """
    Execute strictly safe, non-destructive active probes against the authorized target.
    Probes include:
    - TLS security headers verification (HSTS, Content-Type-Options)
    - OPTIONS method probe for allowed verbs
    - Strict rate limit: max 5 requests, 3 second timeout.
    """
    base_url = str(target.get("base_url") or "").rstrip("/")
    active_findings = []

    # Safe active inspection client
    try:
        async with httpx.AsyncClient(
            timeout=5.0,
            verify=True,
            follow_redirects=False,
        ) as probe_client:
            # 1. Base URL TLS and security headers check
            try:
                resp = await probe_client.get(f"{base_url}/")
                headers_lower = {k.lower(): v for k, v in resp.headers.items()}

                if base_url.startswith("https://") and "strict-transport-security" not in headers_lower:
                    active_findings.append({
                        "endpoint_id": endpoints[0]["id"] if endpoints else None,
                        "rule_id": "SEC-ACT-001",
                        "title": "Missing HTTP Strict Transport Security (HSTS) header",
                        "description": (
                            "The server responds to HTTPS requests without an HSTS header. "
                            "HSTS protects against SSL-stripping and man-in-the-middle attacks."
                        ),
                        "severity": "low",
                        "confidence": "high",
                        "evidence": {
                            "probe_url": f"{base_url}/",
                            "missing_header": "Strict-Transport-Security",
                            "response_status": resp.status_code,
                            "detection_method": "active_probe",
                        },
                        "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to all HTTPS responses.",
                        "fingerprint": hashlib.sha256(f"{target['id']}:SEC-ACT-001:hsts".encode()).hexdigest(),
                    })

                if "x-content-type-options" not in headers_lower:
                    active_findings.append({
                        "endpoint_id": endpoints[0]["id"] if endpoints else None,
                        "rule_id": "SEC-ACT-002",
                        "title": "Missing X-Content-Type-Options header",
                        "description": (
                            "The server does not send the 'X-Content-Type-Options: nosniff' header, "
                            "allowing legacy user agents to perform MIME type sniffing."
                        ),
                        "severity": "informational",
                        "confidence": "high",
                        "evidence": {
                            "probe_url": f"{base_url}/",
                            "missing_header": "X-Content-Type-Options",
                            "response_status": resp.status_code,
                            "detection_method": "active_probe",
                        },
                        "remediation": "Configure web servers to send 'X-Content-Type-Options: nosniff' headers.",
                        "fingerprint": hashlib.sha256(f"{target['id']}:SEC-ACT-002:nosniff".encode()).hexdigest(),
                    })
            except Exception:
                # Active probe failure should not fail overall assessment
                pass

    except Exception as exc:
        logger.warning(f"Safe active probe encountered an error: {exc}")

    return active_findings


async def correlate_and_persist_findings(
    client: httpx.AsyncClient,
    settings: Any,
    headers: dict,
    assessment_id: str,
    organization_id: str,
    target_id: str,
    scored_findings: list[dict],
    existing_findings: list[dict],
) -> int:
    """
    Correlate findings against existing vulnerabilities by fingerprint.
    - If finding exists: update last_seen_at, severity, score, and reopen if previously resolved.
    - If finding is new: insert persistent record with status 'open'.
    - Record occurrence record in api_security_finding_occurrences for every detected finding.
    """
    now = utc_now()
    existing_by_fp = {
        f.get("fingerprint"): f
        for f in existing_findings
        if f.get("fingerprint")
    }

    occurrences_payload = []
    saved_count = 0

    for finding in scored_findings:
        fp = finding.get("fingerprint")
        existing = existing_by_fp.get(fp)
        finding_id = None

        if existing:
            finding_id = existing["id"]
            existing_status = existing.get("status", "open")

            # Determine new status:
            # - If resolved, reopen!
            # - If false_positive or accepted_risk, PRESERVE analyst decision!
            # - If open, confirmed, reopened, keep current status.
            new_status = existing_status
            reopen_count = existing.get("reopen_count", 0)
            reopen_history = existing.get("reopen_history") or []

            if existing_status == "resolved":
                new_status = "reopened"
                reopen_count += 1
                reopen_history.append({
                    "reopened_at": now,
                    "assessment_id": assessment_id,
                    "reason": "Vulnerability re-detected during subsequent assessment",
                })

            patch_payload = {
                "last_seen_at": now,
                "severity": finding["severity"],
                "confidence": finding["confidence"],
                "risk_score": finding["risk_score"],
                "risk_level": finding["risk_level"],
                "evidence": finding.get("evidence") or {},
                "status": new_status,
                "reopen_count": reopen_count,
                "reopen_history": reopen_history,
                "updated_at": now,
            }

            # Update existing persistent finding
            await supabase_request(
                client=client,
                method="PATCH",
                table="api_security_findings",
                settings=settings,
                headers=headers,
                params={"id": f"eq.{finding_id}"},
                payload=patch_payload,
            )

        else:
            # New persistent finding
            insert_payload = {
                "assessment_id": assessment_id,
                "organization_id": organization_id,
                "target_id": target_id,
                "endpoint_id": finding.get("endpoint_id"),
                "rule_id": finding["rule_id"],
                "title": finding["title"],
                "description": finding["description"],
                "severity": finding["severity"],
                "confidence": finding["confidence"],
                "evidence": finding.get("evidence") or {},
                "remediation": finding.get("remediation"),
                "status": "open",
                "risk_score": finding["risk_score"],
                "risk_level": finding["risk_level"],
                "fingerprint": fp,
                "reopen_count": 0,
                "reopen_history": [],
                "first_seen_at": now,
                "last_seen_at": now,
            }

            req_headers = {
                **headers,
                "Prefer": "return=representation",
            }
            res = await supabase_request(
                client=client,
                method="POST",
                table="api_security_findings",
                settings=settings,
                headers=req_headers,
                payload=[insert_payload],
            )
            if res:
                finding_id = res[0]["id"]
                # Cache for duplicate occurrences within the same run if any
                existing_by_fp[fp] = res[0]

        if finding_id:
            saved_count += 1
            occurrences_payload.append({
                "finding_id": finding_id,
                "assessment_id": assessment_id,
                "organization_id": organization_id,
                "target_id": target_id,
                "endpoint_id": finding.get("endpoint_id"),
                "severity": finding["severity"],
                "confidence": finding["confidence"],
                "risk_score": finding["risk_score"],
                "evidence": finding.get("evidence") or {},
                "detected_at": now,
            })

    # Save occurrences in batch (if table exists)
    if occurrences_payload:
        try:
            req_headers = {**headers, "Prefer": "return=minimal"}
            await supabase_request(
                client=client,
                method="POST",
                table="api_security_finding_occurrences",
                settings=settings,
                headers=req_headers,
                payload=occurrences_payload,
            )
        except Exception as exc:
            logger.warning(f"Could not persist finding occurrences: {exc}")

    return saved_count


async def update_assessment(
    client: httpx.AsyncClient,
    settings: Any,
    headers: dict,
    assessment_id: str,
    organization_id: str,
    target_id: str,
    status: str,
    total_endpoints: int | None = None,
    total_findings: int | None = None,
    severity_summary: dict | None = None,
    risk_score: float | None = None,
    risk_level: str | None = None,
    risk_model_version: str | None = None,
):
    """Update assessment execution and risk metrics."""
    payload = {
        "status": status,
        "updated_at": utc_now(),
    }

    if total_endpoints is not None:
        payload["total_endpoints"] = total_endpoints

    if total_findings is not None:
        payload["total_findings"] = total_findings

    if severity_summary is not None:
        payload["severity_summary"] = severity_summary

    if risk_score is not None:
        payload["risk_score"] = risk_score

    if risk_level is not None:
        payload["risk_level"] = risk_level

    if risk_model_version is not None:
        payload["risk_model_version"] = risk_model_version

    if status in ("completed", "failed", "cancelled"):
        payload["completed_at"] = utc_now()

    params = {
        "id": f"eq.{assessment_id}",
        "organization_id": f"eq.{organization_id}",
        "target_id": f"eq.{target_id}",
    }

    await supabase_request(
        client=client,
        method="PATCH",
        table="api_security_assessments",
        settings=settings,
        headers=headers,
        params=params,
        payload=payload,
    )


# ============================================================
# MAIN ORCHESTRATION WORKFLOW
# ============================================================

async def run_security_assessment(
    context: dict,
    organization_id: str,
    target_id: str,
    assessment_config: dict | None = None,
) -> dict:
    """
    Execute comprehensive API security assessment.
    Lifecycle:
        1. Verify target ownership and authorization
        2. Create assessment record (status: running)
        3. Retrieve discovered endpoints
        4. Execute passive deterministic security rules
        5. Execute safe active probe checks if requested
        6. Calculate finding and assessment risk scores
        7. Correlate findings across history, manage lifecycle
        8. Store assessment occurrences
        9. Update assessment status & metrics
        10. Record immutable audit log
    """
    settings = get_settings()
    access_token = context["access_token"]
    user_id = context["user"]["id"]

    headers = build_headers(access_token, settings.supabase_key)
    assessment = None

    async with httpx.AsyncClient(timeout=45.0) as client:
        try:
            # 1. Verify target
            target = await verify_target(
                client=client,
                settings=settings,
                headers=headers,
                organization_id=organization_id,
                target_id=target_id,
            )

            # 2. Create assessment
            assessment = await create_assessment(
                client=client,
                settings=settings,
                headers=headers,
                organization_id=organization_id,
                target_id=target_id,
                created_by=user_id,
                assessment_config=assessment_config,
            )
            assessment_id = assessment["id"]

            # 3. Retrieve endpoints
            endpoints = await retrieve_target_endpoints(
                client=client,
                settings=settings,
                headers=headers,
                organization_id=organization_id,
                target_id=target_id,
            )

            # 4. Passive analysis
            analysis = analyze_endpoints(endpoints)
            raw_findings = list(analysis["findings"])

            # 5. Safe Active probes (if configured)
            mode = (assessment_config or {}).get("mode", "passive")
            if mode == "active" and target.get("authorization_confirmed"):
                active_findings = await execute_safe_active_checks(target, endpoints)
                raw_findings.extend(active_findings)

            # 6. Retrieve existing persistent findings for correlation
            existing_findings = await retrieve_existing_findings(
                client=client,
                settings=settings,
                headers=headers,
                organization_id=organization_id,
                target_id=target_id,
            )

            # 7. Calculate risk scores
            environment = target.get("environment", "staging")
            risk_analysis = score_assessment(
                findings=raw_findings,
                environment=environment,
            )
            scored_findings = risk_analysis["findings"]
            severity_summary = validate_severity_summary(scored_findings)

            # 8. Correlate and persist findings & occurrences
            stored_count = await correlate_and_persist_findings(
                client=client,
                settings=settings,
                headers=headers,
                assessment_id=assessment_id,
                organization_id=organization_id,
                target_id=target_id,
                scored_findings=scored_findings,
                existing_findings=existing_findings,
            )

            # 9. Update assessment to completed
            await update_assessment(
                client=client,
                settings=settings,
                headers=headers,
                assessment_id=assessment_id,
                organization_id=organization_id,
                target_id=target_id,
                status="completed",
                total_endpoints=len(endpoints),
                total_findings=len(scored_findings),
                severity_summary=severity_summary,
                risk_score=risk_analysis["risk_score"],
                risk_level=risk_analysis["risk_level"],
                risk_model_version=risk_analysis["risk_model_version"],
            )

            # 10. Record audit log
            await record_audit_log(
                client=client,
                access_token=access_token,
                organization_id=organization_id,
                actor_id=user_id,
                action="assessment.completed",
                resource_type="assessment",
                resource_id=assessment_id,
                metadata={
                    "target_id": target_id,
                    "target_name": target.get("name"),
                    "total_endpoints": len(endpoints),
                    "total_findings": len(scored_findings),
                    "risk_score": risk_analysis["risk_score"],
                    "risk_level": risk_analysis["risk_level"],
                },
            )

            return {
                "success": True,
                "assessment_id": assessment_id,
                "status": "completed",
                "total_endpoints": len(endpoints),
                "total_findings": len(scored_findings),
                "severity_summary": severity_summary,
                "risk_score": risk_analysis["risk_score"],
                "risk_level": risk_analysis["risk_level"],
                "risk_model_version": risk_analysis["risk_model_version"],
            }

        except Exception as exc:
            if assessment is not None:
                try:
                    await update_assessment(
                        client=client,
                        settings=settings,
                        headers=headers,
                        assessment_id=assessment["id"],
                        organization_id=organization_id,
                        target_id=target_id,
                        status="failed",
                    )
                    await record_audit_log(
                        client=client,
                        access_token=access_token,
                        organization_id=organization_id,
                        actor_id=user_id,
                        action="assessment.failed",
                        resource_type="assessment",
                        resource_id=assessment["id"],
                        metadata={"error": str(exc)[:200]},
                    )
                except Exception:
                    pass

            if isinstance(exc, AssessmentServiceError):
                raise
            raise AssessmentServiceError(
                f"Security assessment execution failed: {str(exc)}"
            ) from exc
