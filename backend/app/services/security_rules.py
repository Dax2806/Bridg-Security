import hashlib
import re
from typing import Any

# ============================================================
# BRIDG SECURITY - DETERMINISTIC SECURITY RULE ENGINE
# OWASP API Security Top 10 Aligned
# ============================================================

SEVERITIES = (
    "critical",
    "high",
    "medium",
    "low",
    "informational",
)

CONFIDENCE_LEVELS = ("high", "medium", "low")

# Fields that may contain sensitive credentials, secrets, or PII.
SENSITIVE_FIELD_NAMES = {
    "password",
    "passwd",
    "password_hash",
    "secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "auth_token",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "private_key",
    "ssn",
    "social_security_number",
    "credit_card",
    "card_number",
    "cvv",
    "bank_account",
    "jwt",
    "pin",
    "secret_key",
    "otp",
}

# Operational paths that deserve review.
SENSITIVE_PATH_PATTERNS = (
    "/debug",
    "/internal",
    "/actuator",
    "/env",
    "/config",
    "/metrics",
    "/phpinfo",
    "/swagger-ui",
    "/trace",
)

# Admin / Function-level patterns
ADMIN_PATH_PATTERNS = (
    "/admin",
    "/manage",
    "/system",
    "/superadmin",
    "/tenant",
    "/users/roles",
    "/permissions",
    "/rbac",
)

# Sensitive business flow patterns
SENSITIVE_FLOW_PATTERNS = (
    "/checkout",
    "/payment",
    "/transfer",
    "/withdraw",
    "/deposit",
    "/password-reset",
    "/reset-password",
    "/forgot-password",
    "/send-otp",
    "/resend-otp",
    "/verify-otp",
    "/login",
    "/signup",
    "/register",
)

# SSRF parameter indicators
SSRF_PARAM_NAMES = {
    "url",
    "uri",
    "target",
    "target_url",
    "webhook",
    "webhook_url",
    "callback",
    "callback_url",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "feed",
    "host",
    "destination",
    "endpoint",
    "proxy",
}

# Object ID path parameter patterns (BOLA indicators)
OBJECT_ID_PARAM_REGEX = re.compile(
    r"\{([a-zA-Z0-9_-]*(?:id|uuid|account|user|order|item|customer|org|tenant)[a-zA-Z0-9_-]*)\}",
    re.IGNORECASE,
)


def normalize_name(value: str) -> str:
    """Normalize field names for consistent matching."""
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
    value = re.sub(r"[^a-zA-Z0-9]+", "_", value)
    return value.strip("_").lower()


def is_sensitive_field(field_name: str) -> bool:
    """Check whether a field name indicates sensitive data."""
    normalized = normalize_name(field_name)
    if normalized in SENSITIVE_FIELD_NAMES:
        return True

    parts = normalized.split("_")
    sensitive_tokens = {
        "password",
        "passwd",
        "secret",
        "token",
        "authorization",
        "ssn",
        "cvv",
        "card",
        "otp",
        "pin",
    }
    return any(part in sensitive_tokens for part in parts)


def compute_fingerprint(
    endpoint: dict,
    rule_id: str,
    context_key: str = "",
) -> str:
    """
    Generate a deterministic, stable fingerprint for finding correlation.
    Guarantees that repeated detections of the same issue resolve to the same identity.
    """
    target_id = str(endpoint.get("target_id") or "")
    endpoint_id = str(endpoint.get("id") or "")
    method = str(endpoint.get("method") or "").upper()
    path = str(endpoint.get("path") or "")

    seed = f"{target_id}:{endpoint_id}:{rule_id}:{method}:{path}:{context_key}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def make_finding(
    endpoint: dict,
    rule_id: str,
    title: str,
    description: str,
    severity: str,
    confidence: str,
    evidence: dict,
    remediation: str,
    context_key: str = "",
) -> dict:
    """Create a normalized security finding with correlation fingerprint."""
    fingerprint = compute_fingerprint(endpoint, rule_id, context_key)
    return {
        "endpoint_id": endpoint.get("id"),
        "rule_id": rule_id,
        "title": title,
        "description": description,
        "severity": severity,
        "confidence": confidence,
        "evidence": evidence,
        "remediation": remediation,
        "fingerprint": fingerprint,
    }


def find_sensitive_schema_fields(
    schema: Any,
    current_path: str = "",
) -> list:
    """Recursively inspect schema properties for sensitive fields."""
    findings = []

    if isinstance(schema, list):
        for index, item in enumerate(schema):
            findings.extend(
                find_sensitive_schema_fields(item, f"{current_path}[{index}]")
            )
        return findings

    if not isinstance(schema, dict):
        return findings

    properties = schema.get("properties", {})
    if isinstance(properties, dict):
        for field_name, field_schema in properties.items():
            field_path = f"{current_path}.{field_name}" if current_path else field_name
            if is_sensitive_field(field_name):
                findings.append({
                    "field": field_name,
                    "schema_path": field_path,
                })
            findings.extend(
                find_sensitive_schema_fields(field_schema, field_path)
            )

    nested_schema_keys = (
        "items",
        "allOf",
        "oneOf",
        "anyOf",
        "schema",
        "$defs",
        "definitions",
    )
    for key in nested_schema_keys:
        nested = schema.get(key)
        if nested is not None:
            findings.extend(find_sensitive_schema_fields(nested, current_path))

    return findings


# ============================================================
# RULE IMPLEMENTATIONS (OWASP API SECURITY TOP 10)
# ============================================================

def check_authentication(endpoint: dict) -> list:
    """
    SEC-001: Missing Authentication (OWASP API2:2023 Broken Authentication)
    Detect endpoints explicitly declared without authentication requirements or lacking security schemes.
    """
    findings = []
    auth_req = endpoint.get("auth_required")
    if auth_req in (False, None):
        path = str(endpoint.get("path") or "")
        # Whitelist public docs / health check endpoints
        if path in ("/health", "/api/health", "/docs", "/openapi.json", "/favicon.ico"):
            return findings

        findings.append(
            make_finding(
                endpoint=endpoint,
                rule_id="SEC-001",
                title="No authentication requirement declared",
                description=(
                    "The discovered API specification indicates that this endpoint "
                    "has no security requirement. If this endpoint exposes internal business logic "
                    "or customer data, authentication should be enforced."
                ),
                severity="medium" if endpoint.get("method") == "GET" else "high",
                confidence="high" if auth_req is False else "medium",
                evidence={
                    "auth_required": auth_req,
                    "method": endpoint.get("method"),
                    "path": endpoint.get("path"),
                    "discovery_source": endpoint.get("discovery_sources", []),
                },
                remediation=(
                    "Verify server-side authentication enforcement and declare explicit security "
                    "schemes in OpenAPI specifications."
                ),
                context_key="no_auth",
            )
        )
    return findings


def check_sensitive_response_data(endpoint: dict) -> list:
    """
    SEC-002: Sensitive Data Exposure (OWASP API3:2023 Broken Object Property Level Authorization)
    Detect potentially sensitive credential/secret field names in response schemas.
    """
    findings = []
    response_schema = endpoint.get("response_schema")
    sensitive_fields = find_sensitive_schema_fields(response_schema)

    if sensitive_fields:
        field_names = [f["field"] for f in sensitive_fields]
        findings.append(
            make_finding(
                endpoint=endpoint,
                rule_id="SEC-002",
                title="Potential sensitive data in response schema",
                description=(
                    "The API response schema contains field names associated with credentials, "
                    "authentication secrets, or sensitive personal information. "
                    "Confirm whether these fields are serialized or properly masked."
                ),
                severity="high" if any("password" in f or "secret" in f or "token" in f for f in field_names) else "medium",
                confidence="medium",
                evidence={
                    "sensitive_fields": sensitive_fields,
                    "schema_source": "OpenAPI response schema",
                },
                remediation=(
                    "Implement response data filtering (Data Transfer Objects), mask PII, "
                    "and avoid serializing passwords, hashes, or internal secrets."
                ),
                context_key=",".join(sorted(field_names)),
            )
        )
    return findings


def check_sensitive_url_parameters(endpoint: dict) -> list:
    """
    SEC-003: Sensitive Information in URL Parameters (OWASP API8:2023 Security Misconfiguration)
    Detect sensitive credentials or tokens passed in query or path parameters.
    """
    findings = []
    parameters = endpoint.get("parameters") or []
    sensitive_params = []

    for param in parameters:
        if not isinstance(param, dict):
            continue
        pname = str(param.get("name", ""))
        ploc = param.get("in")
        if ploc in ("query", "path") and is_sensitive_field(pname):
            sensitive_params.append({"name": pname, "location": ploc})

    if sensitive_params:
        findings.append(
            make_finding(
                endpoint=endpoint,
                rule_id="SEC-003",
                title="Sensitive information in URL parameters",
                description=(
                    "The endpoint specification declares credentials or tokens in URL parameters. "
                    "URL parameters are frequently logged by web proxies, load balancers, "
                    "and browser histories, leading to credential leakage."
                ),
                severity="medium",
                confidence="high",
                evidence={"sensitive_parameters": sensitive_params},
                remediation=(
                    "Move sensitive parameters to HTTP request headers (Authorization, X-API-Key) "
                    "or encrypted request bodies."
                ),
                context_key=",".join(sorted(p["name"] for p in sensitive_params)),
            )
        )
    return findings


def check_dangerous_methods(endpoint: dict) -> list:
    """
    SEC-004: Dangerous HTTP Method (OWASP API8:2023 Security Misconfiguration)
    Detect TRACE or CONNECT methods.
    """
    findings = []
    method = str(endpoint.get("method", "")).upper()
    if method in ("TRACE", "CONNECT"):
        findings.append(
            make_finding(
                endpoint=endpoint,
                rule_id="SEC-004",
                title="Potentially dangerous HTTP method enabled",
                description=(
                    f"The endpoint specification enables the {method} method. TRACE can be leveraged "
                    "for Cross-Site Tracing (XST) attacks to steal cookies, and CONNECT may allow proxy abuse."
                ),
                severity="medium",
                confidence="high",
                evidence={"http_method": method},
                remediation=(
                    f"Disable HTTP {method} support in web server, API gateway, and framework configurations."
                ),
                context_key=method,
            )
        )
    return findings


def check_sensitive_paths(endpoint: dict) -> list:
    """
    SEC-005: Operational or Debug Endpoint (OWASP API9:2023 Improper Inventory Management)
    Detect paths associated with internal operational or diagnostic tooling.
    """
    findings = []
    path = str(endpoint.get("path", "")).lower()
    matched = [p for p in SENSITIVE_PATH_PATTERNS if p in path]

    if matched:
        findings.append(
            make_finding(
                endpoint=endpoint,
                rule_id="SEC-005",
                title="Sensitive operational or diagnostic endpoint pattern",
                description=(
                    "The endpoint path matches diagnostic, internal, or actuator functionality. "
                    "Exposing management or metrics endpoints to public consumers can leak environment "
                    "details, credentials, or internal topology."
                ),
                severity="low",
                confidence="medium",
                evidence={"endpoint_path": endpoint.get("path"), "matched_patterns": matched},
                remediation=(
                    "Restrict operational and actuator endpoints to internal administrative subnets "
                    "or secure them with mutual TLS."
                ),
                context_key=",".join(sorted(matched)),
            )
        )
    return findings


def check_broken_object_level_auth(endpoint: dict) -> list:
    """
    SEC-006: Broken Object Level Authorization Indicator (OWASP API1:2023 BOLA)
    Detect endpoints accessing resources by direct object ID without declared auth or scopes.
    """
    findings = []
    path = str(endpoint.get("path", ""))
    method = str(endpoint.get("method", "")).upper()

    matches = OBJECT_ID_PARAM_REGEX.findall(path)
    if matches and method in ("GET", "PUT", "PATCH", "DELETE"):
        # If explicitly unauthenticated or no auth required
        if endpoint.get("auth_required") in (False, None):
            findings.append(
                make_finding(
                    endpoint=endpoint,
                    rule_id="SEC-006",
                    title="Unauthenticated object identifier access (BOLA risk)",
                    description=(
                        f"The endpoint accesses resource identifiers ({', '.join(matches)}) "
                        "without declared authentication requirements. This is a high-risk indicator "
                        "for Broken Object Level Authorization (IDOR)."
                    ),
                    severity="critical" if method in ("DELETE", "PUT", "PATCH") else "high",
                    confidence="medium",
                    evidence={
                        "path": path,
                        "method": method,
                        "identified_parameters": matches,
                        "auth_required": endpoint.get("auth_required"),
                    },
                    remediation=(
                        "Ensure that every request referencing an object ID verifies that the "
                        "authenticated user owns or is authorized to access that specific object."
                    ),
                    context_key=f"bola_{','.join(sorted(matches))}",
                )
            )
    return findings


def check_unrestricted_resource_consumption(endpoint: dict) -> list:
    """
    SEC-007: Unrestricted Resource Consumption (OWASP API4:2023)
    Detect collection endpoints (GET) returning lists without pagination or array payloads without limits.
    """
    findings = []
    method = str(endpoint.get("method", "")).upper()
    path = str(endpoint.get("path", ""))
    parameters = endpoint.get("parameters") or []

    # If it's a GET collection endpoint (e.g. /users, /orders, /items) without {id} in path
    if method == "GET" and not OBJECT_ID_PARAM_REGEX.search(path):
        param_names = {
            str(p.get("name", "")).lower()
            for p in parameters
            if isinstance(p, dict)
        }
        pagination_tokens = {"limit", "offset", "page", "pagesize", "page_size", "cursor", "per_page", "skip", "take"}
        has_pagination = any(token in param_names for token in pagination_tokens)

        # Check if response schema indicates an array without maxItems
        response_schema = endpoint.get("response_schema") or {}
        is_array_response = (
            response_schema.get("type") == "array"
            or "items" in response_schema
            or any(
                isinstance(v, dict) and (v.get("type") == "array" or "items" in v)
                for v in response_schema.get("properties", {}).values()
            )
        )

        if not has_pagination and is_array_response:
            findings.append(
                make_finding(
                    endpoint=endpoint,
                    rule_id="SEC-007",
                    title="Collection endpoint lacks pagination controls",
                    description=(
                        "The GET collection endpoint appears to return an array of objects without "
                        "declaring standard pagination parameters (limit, page, cursor). This can lead to "
                        "excessive memory consumption and DoS when large datasets accumulate."
                    ),
                    severity="low",
                    confidence="medium",
                    evidence={
                        "path": path,
                        "method": method,
                        "declared_parameters": list(param_names),
                    },
                    remediation=(
                        "Implement pagination controls (limit/offset or cursor-based) with a mandatory "
                        "upper bound on the maximum number of items returned."
                    ),
                    context_key="missing_pagination",
                )
            )
    return findings


def check_broken_function_level_auth(endpoint: dict) -> list:
    """
    SEC-008: Broken Function Level Authorization Indicator (OWASP API5:2023 BFLA)
    Detect administrative endpoints exposed without strict role authorization.
    """
    findings = []
    path = str(endpoint.get("path", "")).lower()
    matched_admin = [p for p in ADMIN_PATH_PATTERNS if p in path]

    if matched_admin:
        if endpoint.get("auth_required") in (False, None):
            findings.append(
                make_finding(
                    endpoint=endpoint,
                    rule_id="SEC-008",
                    title="Administrative function exposed without authentication (BFLA)",
                    description=(
                        f"The endpoint matches an administrative path pattern ({', '.join(matched_admin)}) "
                        "yet lacks authentication. Administrative functions must enforce strict RBAC."
                    ),
                    severity="critical",
                    confidence="high",
                    evidence={
                        "path": endpoint.get("path"),
                        "matched_patterns": matched_admin,
                        "auth_required": endpoint.get("auth_required"),
                    },
                    remediation=(
                        "Enforce strict role-based access control (RBAC), requiring administrative privileges "
                        "before invoking management functions."
                    ),
                    context_key=f"bfla_{','.join(sorted(matched_admin))}",
                )
            )
        else:
            findings.append(
                make_finding(
                    endpoint=endpoint,
                    rule_id="SEC-008",
                    title="Administrative endpoint requires function-level access verification",
                    description=(
                        f"The endpoint path ({', '.join(matched_admin)}) provides administrative functionality. "
                        "Ensure server-side authorization checks verify the user has administrative privileges."
                    ),
                    severity="informational",
                    confidence="low",
                    evidence={
                        "path": endpoint.get("path"),
                        "matched_patterns": matched_admin,
                    },
                    remediation=(
                        "Verify that all administrative endpoints enforce explicit RBAC/ABAC role checks."
                    ),
                    context_key=f"bfla_info_{','.join(sorted(matched_admin))}",
                )
            )
    return findings


def check_ssrf_parameters(endpoint: dict) -> list:
    """
    SEC-009: Potential Server-Side Request Forgery Exposure (OWASP API7:2023 SSRF)
    Detect parameters accepting remote URLs or callback targets without validation.
    """
    findings = []
    parameters = endpoint.get("parameters") or []
    matched_params = []

    for param in parameters:
        if not isinstance(param, dict):
            continue
        pname = str(param.get("name", "")).lower()
        if pname in SSRF_PARAM_NAMES or any(token in pname for token in ("webhook", "callback", "redirect_uri")):
            matched_params.append({"name": param.get("name"), "in": param.get("in")})

    # Also inspect request schema properties
    req_schema = endpoint.get("request_schema")
    if isinstance(req_schema, dict):
        props = req_schema.get("properties", {})
        if isinstance(props, dict):
            for prop_name in props:
                pname = str(prop_name).lower()
                if pname in SSRF_PARAM_NAMES or any(token in pname for token in ("webhook", "callback", "redirect_uri")):
                    matched_params.append({"name": prop_name, "in": "body"})

    if matched_params:
        findings.append(
            make_finding(
                endpoint=endpoint,
                rule_id="SEC-009",
                title="Potential Server-Side Request Forgery (SSRF) parameter",
                description=(
                    "The endpoint accepts parameters that reference remote URLs or webhooks. "
                    "If the backend fetches these URLs without strict IP filtering, an attacker could "
                    "target internal cloud metadata services (169.254.169.254) or intranet systems."
                ),
                severity="medium",
                confidence="medium",
                evidence={"ssrf_parameters": matched_params},
                remediation=(
                    "Validate and whitelist target hostnames, block loopback (127.0.0.1) and link-local "
                    "(169.254.169.254) addresses, and disable HTTP redirects on outbound clients."
                ),
                context_key=",".join(sorted(p["name"] for p in matched_params)),
            )
        )
    return findings


def check_sensitive_business_flows(endpoint: dict) -> list:
    """
    SEC-010: Unrestricted Access to Sensitive Business Flows (OWASP API6:2023)
    Detect high-impact business flows (checkout, transfer, password reset) lacking explicit rate controls.
    """
    findings = []
    path = str(endpoint.get("path", "")).lower()
    matched_flows = [p for p in SENSITIVE_FLOW_PATTERNS if p in path]

    if matched_flows:
        findings.append(
            make_finding(
                endpoint=endpoint,
                rule_id="SEC-010",
                title="Sensitive business flow requires anti-automation protection",
                description=(
                    f"The endpoint matches a sensitive business flow pattern ({', '.join(matched_flows)}). "
                    "Business flows handling financial transactions, account creation, or password resets "
                    "are primary targets for automated abuse, credential stuffing, and bot attacks."
                ),
                severity="low",
                confidence="low",
                evidence={
                    "path": endpoint.get("path"),
                    "matched_flows": matched_flows,
                },
                remediation=(
                    "Implement rate limiting, velocity checks, CAPTCHA/step-up challenges, "
                    "and anomaly detection on sensitive business flows."
                ),
                context_key=",".join(sorted(matched_flows)),
            )
        )
    return findings


def check_unsafe_api_consumption(endpoint: dict) -> list:
    """
    SEC-011: Unsafe Consumption of APIs (OWASP API10:2023)
    Detect webhook receiver endpoints lacking signature verification headers.
    """
    findings = []
    path = str(endpoint.get("path", "")).lower()
    method = str(endpoint.get("method", "")).upper()

    if method == "POST" and any(token in path for token in ("webhook", "callback", "listener", "hook")):
        parameters = endpoint.get("parameters") or []
        header_names = {
            str(p.get("name", "")).lower()
            for p in parameters
            if isinstance(p, dict) and p.get("in") == "header"
        }
        signature_tokens = {"signature", "sig", "hmac", "token", "secret", "hub-signature"}
        has_sig_header = any(
            any(sig in h for sig in signature_tokens)
            for h in header_names
        )

        if not has_sig_header:
            findings.append(
                make_finding(
                    endpoint=endpoint,
                    rule_id="SEC-011",
                    title="Webhook receiver endpoint missing signature verification schema",
                    description=(
                        "The webhook endpoint specification does not document signature verification "
                        "headers (such as X-Hub-Signature or HMAC headers). Unauthenticated webhook ingestion "
                        "permits malicious actors to forge events and tamper with internal state."
                    ),
                    severity="medium",
                    confidence="medium",
                    evidence={
                        "path": endpoint.get("path"),
                        "method": method,
                        "header_parameters": list(header_names),
                    },
                    remediation=(
                        "Enforce cryptographic signature verification (HMAC-SHA256) on incoming webhook "
                        "payloads using a shared secret."
                    ),
                    context_key="missing_webhook_sig",
                )
            )
    return findings


# ============================================================
# MAIN SECURITY ASSESSMENT RUNNERS
# ============================================================

ALL_RULES = (
    check_authentication,
    check_sensitive_response_data,
    check_sensitive_url_parameters,
    check_dangerous_methods,
    check_sensitive_paths,
    check_broken_object_level_auth,
    check_unrestricted_resource_consumption,
    check_broken_function_level_auth,
    check_ssrf_parameters,
    check_sensitive_business_flows,
    check_unsafe_api_consumption,
)


def analyze_endpoint(endpoint: dict) -> list[dict]:
    """Run all registered deterministic security rules against a single endpoint."""
    findings = []
    for rule in ALL_RULES:
        try:
            results = rule(endpoint)
            findings.extend(results)
        except Exception:
            # Defensive execution so one rule fault does not abort assessment
            pass
    return findings


def analyze_endpoints(endpoints: list[dict]) -> dict:
    """Run security analysis against an endpoint inventory."""
    all_findings = []
    for ep in endpoints:
        all_findings.extend(analyze_endpoint(ep))

    severity_summary = {s: 0 for s in SEVERITIES}
    for f in all_findings:
        sev = f["severity"]
        if sev in severity_summary:
            severity_summary[sev] += 1

    return {
        "total_endpoints": len(endpoints),
        "total_findings": len(all_findings),
        "severity_summary": severity_summary,
        "findings": all_findings,
    }
