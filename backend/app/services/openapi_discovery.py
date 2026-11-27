
import asyncio
import ipaddress
import json
import socket

from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx
import yaml

from app.services.openapi_parser import (
    OpenAPIParseError,
    parse_openapi_document,
)


# ============================================
# CONFIGURATION
# ============================================

SPEC_CANDIDATES = [
    "openapi.json",
    "swagger.json",
    "api-docs",
    "v3/api-docs",
    "docs/openapi.json",
    "openapi.yaml",
    "openapi.yml",
    "swagger.yaml",
    "swagger.yml",
    "api/openapi.json",
]

REQUEST_TIMEOUT = 10.0
MAX_SPEC_SIZE = 2 * 1024 * 1024

# Exact local development test API.
LOCAL_TEST_HOST = "127.0.0.1"
LOCAL_TEST_PORT = 9000


# ============================================
# DISCOVERY RESULT
# ============================================

@dataclass
class DiscoveryResult:
    success: bool
    target_url: str
    specification_url: str | None
    specification_format: str | None
    title: str | None
    version: str | None
    endpoints: list[dict]
    attempts: list[dict]


# ============================================
# LOCAL DEVELOPMENT TARGET CHECK
# ============================================

def _is_local_test_target(
    parsed,
    allow_localhost: bool,
) -> bool:
    return (
        allow_localhost
        and parsed.scheme.lower() == "http"
        and parsed.hostname in (LOCAL_TEST_HOST, "localhost")
        and parsed.port == LOCAL_TEST_PORT
    )


# ============================================
# URL VALIDATION
# ============================================

def _validate_url_format(
    url: str,
    allow_localhost: bool = False,
):
    try:
        parsed = urlsplit(url)

        if not parsed.hostname:
            raise ValueError("URL hostname is missing.")

        if parsed.username or parsed.password:
            raise ValueError("URL credentials are not allowed.")

        if parsed.query or parsed.fragment:
            raise ValueError(
                "Query strings and fragments are not allowed."
            )

        # Explicit local test API exception.
        if _is_local_test_target(parsed, allow_localhost):
            return parsed

        # All other targets must use HTTPS.
        if parsed.scheme.lower() != "https":
            raise ValueError("Only HTTPS targets are supported.")

        if parsed.port not in (None, 443):
            raise ValueError("Only HTTPS port 443 is allowed.")

        return parsed

    except ValueError as exc:
        raise ValueError(f"Unsafe target URL: {exc}") from exc


# ============================================
# DESTINATION VALIDATION
# ============================================

async def _validate_public_destination(
    url: str,
    allow_localhost: bool = False,
):
    parsed = _validate_url_format(
        url,
        allow_localhost,
    )

    # Only this exact local development target is allowed
    # to bypass public-IP validation.
    if _is_local_test_target(parsed, allow_localhost):
        return parsed

    hostname = parsed.hostname

    try:
        try:
            addresses = [
                ipaddress.ip_address(hostname)
            ]

        except ValueError:
            records = await asyncio.to_thread(
                socket.getaddrinfo,
                hostname,
                443,
                type=socket.SOCK_STREAM,
            )

            addresses = [
                ipaddress.ip_address(record[4][0])
                for record in records
            ]

        if not addresses:
            raise ValueError(
                "Hostname did not resolve to an IP address."
            )

        for address in addresses:
            if not address.is_global:
                raise ValueError(
                    "Target resolves to a non-public IP address."
                )

    except socket.gaierror as exc:
        raise ValueError(
            "Unable to resolve target hostname."
        ) from exc

    return parsed


# ============================================
# CANDIDATE URL GENERATION
# ============================================

def _generate_candidate_urls(
    base_url: str,
    allow_localhost: bool = False,
) -> list[str]:

    parsed = _validate_url_format(
        base_url,
        allow_localhost,
    )

    base = base_url.rstrip("/") + "/"

    origin = f"{parsed.scheme}://{parsed.netloc}/"

    candidates = []

    for candidate in SPEC_CANDIDATES:
        candidates.append(
            urljoin(base, candidate)
        )

        candidates.append(
            urljoin(origin, candidate)
        )

    return list(dict.fromkeys(candidates))


# ============================================
# RESPONSE SIZE PROTECTION
# ============================================

async def _read_limited_response(
    response: httpx.Response,
) -> bytes:

    content_length = response.headers.get(
        "content-length"
    )

    if content_length:
        try:
            if int(content_length) > MAX_SPEC_SIZE:
                raise ValueError(
                    "Specification exceeds the 2 MB size limit."
                )

        except ValueError as exc:
            if "size limit" in str(exc):
                raise

            raise ValueError(
                "Invalid response content length."
            ) from exc

    content = bytearray()

    async for chunk in response.aiter_bytes():

        content.extend(chunk)

        if len(content) > MAX_SPEC_SIZE:
            raise ValueError(
                "Specification exceeds the 2 MB size limit."
            )

    return bytes(content)


# ============================================
# SPECIFICATION METADATA
# ============================================

def _load_metadata(content: bytes) -> dict:

    try:
        metadata = json.loads(content)

    except (ValueError, UnicodeDecodeError):
        try:
            metadata = yaml.safe_load(content)

        except yaml.YAMLError as exc:
            raise OpenAPIParseError(
                "Unable to read specification metadata."
            ) from exc

    if not isinstance(metadata, dict):
        raise OpenAPIParseError(
            "Specification metadata must be an object."
        )

    return metadata


# ============================================
# FORMAT DETECTION
# ============================================

def _detect_format(
    content: bytes,
    content_type: str,
) -> str:

    content_type = content_type.lower()

    if "json" in content_type:
        return "json"

    if "yaml" in content_type or "yml" in content_type:
        return "yaml"

    try:
        json.loads(content)
        return "json"

    except (ValueError, UnicodeDecodeError):
        return "yaml"


# ============================================
# OPENAPI DISCOVERY ENGINE
# ============================================

async def discover_openapi(
    base_url: str,
    allow_localhost: bool = False,
) -> DiscoveryResult:
    """
    Discover and parse an OpenAPI or Swagger document.

    Localhost support is limited to the exact development
    endpoint 127.0.0.1:9000 and requires allow_localhost=True.

    This function does not write to Supabase.
    """

    attempts = []

    # ----------------------------------------
    # Validate registered target
    # ----------------------------------------

    try:
        parsed_base = _validate_url_format(
            base_url,
            allow_localhost,
        )

        await _validate_public_destination(
            base_url,
            allow_localhost,
        )

        candidates = _generate_candidate_urls(
            base_url,
            allow_localhost,
        )

    except ValueError as exc:

        return DiscoveryResult(
            success=False,
            target_url=base_url,
            specification_url=None,
            specification_format=None,
            title=None,
            version=None,
            endpoints=[],
            attempts=[
                {
                    "status": "rejected",
                    "reason": str(exc),
                }
            ],
        )

    # ----------------------------------------
    # HTTP configuration
    # ----------------------------------------

    headers = {
        "User-Agent": "Z-Security-API-Sentinel/0.1",
        "Accept": (
            "application/json, "
            "application/yaml, "
            "text/yaml, "
            "application/x-yaml"
        ),
    }

    async with httpx.AsyncClient(
        timeout=REQUEST_TIMEOUT,
        follow_redirects=False,
        trust_env=False,
        verify=True,
        headers=headers,
    ) as client:

        for candidate_url in candidates:

            try:
                parsed_candidate = _validate_url_format(
                    candidate_url,
                    allow_localhost,
                )

                # Candidate must remain on the same origin.
                if (
                    parsed_candidate.scheme != parsed_base.scheme
                    or parsed_candidate.hostname != parsed_base.hostname
                    or parsed_candidate.port != parsed_base.port
                ):
                    attempts.append({
                        "url": candidate_url,
                        "status": "rejected",
                        "reason": "Candidate is outside the registered origin.",
                    })
                    continue

                # Revalidate the destination before each request.
                await _validate_public_destination(
                    candidate_url,
                    allow_localhost,
                )

                async with client.stream(
                    "GET",
                    candidate_url,
                ) as response:

                    if response.status_code != 200:
                        attempts.append({
                            "url": candidate_url,
                            "status": "skipped",
                            "http_status": response.status_code,
                        })
                        continue

                    content_type = response.headers.get(
                        "content-type",
                        "",
                    )

                    if "text/html" in content_type.lower():
                        attempts.append({
                            "url": candidate_url,
                            "status": "skipped",
                            "reason": "Received HTML instead of a specification.",
                        })
                        continue

                    content = await _read_limited_response(
                        response
                    )

                # --------------------------------
                # Parse specification
                # --------------------------------

                endpoints = parse_openapi_document(
                    content
                )

                metadata = _load_metadata(content)

                info = metadata.get("info", {})

                if not isinstance(info, dict):
                    info = {}

                spec_format = _detect_format(
                    content,
                    content_type,
                )

                attempts.append({
                    "url": candidate_url,
                    "status": "success",
                    "endpoints_found": len(endpoints),
                })

                return DiscoveryResult(
                    success=True,
                    target_url=base_url,
                    specification_url=candidate_url,
                    specification_format=spec_format,
                    title=info.get("title"),
                    version=info.get("version"),
                    endpoints=endpoints,
                    attempts=attempts,
                )

            except (
                ValueError,
                OpenAPIParseError,
                httpx.RequestError,
            ) as exc:

                attempts.append({
                    "url": candidate_url,
                    "status": "failed",
                    "reason": str(exc),
                })

                continue

    # ----------------------------------------
    # No valid specification found
    # ----------------------------------------

    return DiscoveryResult(
        success=False,
        target_url=base_url,
        specification_url=None,
        specification_format=None,
        title=None,
        version=None,
        endpoints=[],
        attempts=attempts,
    )
