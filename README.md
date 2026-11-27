# Bridg Security — Enterprise API Security Platform

> **Bridg Security (Z Security)** is an intelligent, multi-tenant API Security Platform engineered to discover, inventory, analyze, and continuously protect modern REST and microservice APIs against the **OWASP API Security Top 10**.

---

## 1. Architectural Overview

Bridg Security follows a decoupled, cloud-native architecture combining **FastAPI** high-performance Python services with a **React 19 + TypeScript** SPA and **Supabase PostgreSQL** with strict **Row Level Security (RLS)**.

```
┌────────────────────────────────────────────────────────────────────────┐
│               Bridg Security Platform Architecture                     │
└────────────────────────────────────────────────────────────────────────┘

    [ React 19 + TypeScript SPA ]  (Port 5173 - Dark Graphite & Lime Theme)
      ├── Security Posture Overview Dashboard
      ├── Target & Asset Registry (Dev / Staging / Prod)
      ├── Route Discovery & Schema Inspection (OpenAPI 3.0/3.1/Swagger)
      ├── Vulnerability Findings & Triage (6 Lifecycle States)
      ├── Assessment Engine & Comparative Scan Deltas
      ├── Deterministic Risk Analytics & Posture Scoring (0 - 100)
      ├── Executive & Technical PDF / CSV Reporting
      ├── Organization RBAC (Owner, Admin, Analyst, Auditor)
      └── Immutable Audit Trail & Compliance Log
                 │
                 │ REST / Bearer JWT / JSON
                 ▼
    [ FastAPI Security Engine ]    (Port 8000)
      ├── API Target Manager & Audit Interceptor
      ├── OpenAPI Discovery & Schema Extraction Engine
      ├── Modular Rule Engine (SEC-001 through SEC-011)
      │     ├── Passive Specification & Schema Analysis
      │     └── Safe Active Probes (Scope & Rate Limited)
      ├── Deterministic Vulnerability Correlation (SHA-256 Fingerprinting)
      ├── Risk Scoring Engine (`risk_v2_comprehensive` model)
      ├── Zero-Dependency PDF 1.4 Binary Report Builder
      └── Audit Logging Subsystem
                 │
                 │ PostgreSQL RLS / Service Client
                 ▼
    [ Supabase PostgreSQL Storage ]
      ├── `api_targets` (Scoped by `organization_id`)
      ├── `api_endpoints` (Route inventory & schema metadata)
      ├── `api_security_findings` (Persistent lifecycle identity)
      ├── `api_security_finding_occurrences` (Scan-level evidence)
      ├── `api_security_assessments` (Execution records & risk totals)
      ├── `organization_members` & `profiles` (RBAC enforcement)
      └── `audit_logs` (Immutable administrative audit trail)
```

---

## 2. Core Platform Modules

| Module | Title | Key Capabilities |
| :--- | :--- | :--- |
| **Module A** | **Multi-Tenant Org & RBAC** | Organization isolation, user management, RBAC roles (`owner`, `admin`, `analyst`, `auditor`), profile settings, session management. |
| **Module B** | **API Target Management** | Multi-environment targets (`development`, `staging`, `production`), URL validation, update, safe delete with audit logging, detail views. |
| **Module C** | **API Discovery & Inventory** | OpenAPI 3.0, 3.1, and Swagger 2.0 ingestion via URL or raw spec; extraction of endpoints, HTTP methods, parameters, request/response schemas, and auth schemes. |
| **Module D** | **Security Assessment Engine** | Organization-scoped execution, passive structural analysis, and non-destructive active probes with rate limiting and target scoping. |
| **Module E** | **OWASP Security Rules Engine** | 11 comprehensive rules mapping directly to OWASP API Security Top 10 with severity, confidence, evidence, and remediation advice. |
| **Module F** | **Vulnerability Correlation & Lifecycle** | Deterministic SHA-256 fingerprinting; separation of persistent findings from assessment occurrences; 6 lifecycle states (`open`, `confirmed`, `false_positive`, `resolved`, `accepted_risk`, `reopened`). |
| **Module G** | **Risk Scoring Engine** | `risk_v2_comprehensive` reproducible scoring model; finding scores (0–10) and normalized assessment risk scores (0–100) factoring severity, confidence, exposure, and environment. |
| **Module H** | **Security Dashboard & Analytics** | Real-time posture summary, target risk distribution, severity breakdown, active vs. resolved counts, and recent security events. |
| **Module I** | **Assessment History & Comparison** | Side-by-side assessment diffing (`/assessments/compare`), tracking newly introduced, resolved, persistent, and reopened vulnerabilities. |
| **Module J** | **Security Reporting Engine** | Zero-dependency native PDF 1.4 vector generator producing branded executive & technical reports, plus automated CSV data exports. |
| **Module K** | **Audit Logging & Compliance** | Immutable audit trail (`audit_logs`) recording user actions, target changes, status transitions, and scan launches. |
| **Module L** | **Modern Frontend UI** | Dark graphite (`#101211`) and electric lime (`#c6f36a`) interface with 14 modular views, interactive modals, and real-time feedback. |

---

## 3. Detection Rules Catalog (OWASP API Top 10)

| Rule ID | Rule Name | OWASP Category | Detection Mode | Description |
| :--- | :--- | :--- | :--- | :--- |
| **SEC-001** | Missing Endpoint Authentication | API2:2023 Broken Authentication | Passive + Active | Unprotected API endpoints exposing state-changing or sensitive operations without auth schemes. |
| **SEC-002** | Sensitive Data Exposure | API3:2023 Broken Object Property Level Authorization | Passive | Detection of passwords, tokens, API keys, SSNs, credit card numbers, or PII in response schemas. |
| **SEC-003** | Insecure Transport Protocol | API8:2023 Security Misconfiguration | Passive + Active | Plain HTTP endpoint URLs lacking TLS/SSL encryption in staging or production. |
| **SEC-004** | Missing Pagination / Limit Controls | API4:2023 Unrestricted Resource Consumption | Passive | Collection-returning endpoints (`GET /items`) without `limit`, `offset`, `page`, or `size` parameters. |
| **SEC-005** | Broken Object Level Authorization (BOLA) | API1:2023 Broken Object Level Authorization | Passive + Active | Resource ID path parameters (`/users/{id}`) accessible without multi-tenant object-level auth checks. |
| **SEC-006** | Broken Function Level Authorization (BFLA) | API5:2023 Broken Function Level Authorization | Passive | Administrative routes (`/admin/`, `/system/`, `/internal/`) exposed with standard user authentication. |
| **SEC-007** | Mass Assignment Potential | API3:2023 Broken Object Property Level Authorization | Passive | Unrestricted JSON request bodies accepting privileged attributes (`is_admin`, `role`, `verified`). |
| **SEC-008** | SSRF Request Vector | API7:2023 Server Side Request Forgery | Passive | URL, webhook, or callback destination parameters accepted without strict domain allowlisting. |
| **SEC-009** | Unrestricted Business Flow | API6:2023 Unrestricted Access to Sensitive Flows | Passive | High-impact actions (`checkout`, `transfer`, `reset-password`, `otp`) without rate-limiting headers. |
| **SEC-010** | Unsafe Third-Party Consumption | API10:2023 Unsafe Consumption of APIs | Passive | Endpoints integrating external upstream webhooks or redirects without validation or TLS. |
| **SEC-011** | Deprecated / Shadow API Endpoint | API9:2023 Improper Inventory Management | Passive | Active routes flagged with deprecated tags, legacy version paths (`/v1/beta`), or shadow status. |

---

## 4. Finding Correlation & Vulnerability Lifecycle

Unlike basic scanners that create duplicate records on every scan, Bridg Security maintains a **persistent finding identity**:

```
Persistent Finding Fingerprint = SHA-256(
    organization_id + ":" + target_id + ":" + endpoint_path + ":" + http_method + ":" + rule_id
)
```

### Lifecycle State Machine

```
              ┌──────────────┐
              │     OPEN     │◄────────────┐
              └──────┬───────┘             │
                     │                     │
      ┌──────────────┼──────────────┐      │
      ▼              ▼              ▼      │ Re-detected
┌───────────┐ ┌─────────────┐ ┌──────────┐ │ in subsequent
│ CONFIRMED │ │FALSE_POSITIV│ │ACCEPTED_ │ │ assessment
└─────┬─────┘ └─────────────┘ │   RISK   │ │
      │                       └──────────┘ │
      ▼                                    │
┌───────────┐                              │
│ RESOLVED  │──────────────────────────────┘
└─────┬─────┘
      ▼
┌───────────┐
│ REOPENED  │ (Increments `reopen_count`, records timestamp in `reopen_history`)
└───────────┘
```

- **Persistent Finding Record (`api_security_findings`)**: Holds `first_seen_at`, `last_seen_at`, current status, risk score, and reopen history.
- **Assessment Occurrence Record (`api_security_finding_occurrences`)**: Holds individual scan evidence, assessment ID, detection timestamp, and point-in-time severity.

---

## 5. Risk Scoring Engine (`risk_v2_comprehensive`)

Risk scores are 100% reproducible and explainable:

### Finding Risk Score (0 – 10)
$$\text{Finding Score} = \min\Big(10,\; \text{Base Severity Points} \times \text{Confidence Multiplier} \times \text{Exposure Factor} \times \text{Env Factor}\Big)$$

| Severity | Base Points |
| :--- | :--- |
| **Critical** | 9.5 |
| **High** | 7.5 |
| **Medium** | 5.0 |
| **Low** | 2.5 |
| **Informational** | 1.0 |

- **Confidence Multiplier**: `confirmed` (1.0), `high` (0.9), `medium` (0.75), `low` (0.5).
- **Environment Factor**: `production` (1.2), `staging` (1.0), `development` (0.8).
- **Exposure Factor**: Public / unauthenticated (1.15), Authenticated (1.0).

### Assessment Risk Score (0 – 100)
$$\text{Raw Total} = \sum (\text{Finding Risk Score} \times \text{Weight})$$
$$\text{Assessment Score} = \text{round}\left(100 \times \left(1 - e^{-\frac{\text{Raw Total}}{50}}\right)\right)$$

This saturation model guarantees that risk is normalized between 0 and 100, where:
- **0–24**: Low Risk
- **25–49**: Medium Risk
- **50–74**: High Risk
- **75–100**: Critical Risk

---

## 6. Getting Started & Development Guide

### Prerequisites
- Python 3.10+
- Node.js 18+ and npm
- Supabase Project (PostgreSQL with RLS)

### 1. Database Setup
Apply migrations located in `supabase/migrations/`:
```bash
# Apply initial schema & correlation tables
supabase db push
# Or run migrations in Supabase SQL editor:
# 1. 20261104183000_initial_schema.sql
# 2. 20261112100000_vulnerability_lifecycle_correlation.sql
```

### 2. Backend Setup
```powershell
# Navigate to backend directory
cd backend

# Activate virtual environment
.\venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Run pytest unit tests
pytest -p no:anyio

# Start the FastAPI server
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
Backend health check: `http://127.0.0.1:8000/health`

### 3. Frontend Setup
```powershell
# Navigate to frontend directory
cd frontend

# Install packages
npm install

# Run TypeScript check & production build
npm run build

# Start development server
npm run dev
```
Frontend UI will be live at: `http://localhost:5173`

### 4. Local Test API (Vulnerable Target for Live Scanning)
To test discovery and security scanning locally:
```powershell
python local_test_api/main.py
```
This boots a vulnerable sample API on `http://127.0.0.1:9000` with OpenAPI documentation at `http://127.0.0.1:9000/openapi.json`.

---

## 7. Role-Based Access Control (RBAC)

| Permission / Action | Owner | Admin | Analyst | Auditor |
| :--- | :---: | :---: | :---: | :---: |
| View Targets, Endpoints, Findings | Yes | Yes | Yes | Yes |
| Download PDF & CSV Security Reports | Yes | Yes | Yes | Yes |
| View Immutable Audit Trail | Yes | Yes | Yes | Yes |
| Execute Security Assessments | Yes | Yes | Yes | No |
| Update Finding Lifecycle State | Yes | Yes | Yes | No |
| Create / Edit API Targets | Yes | Yes | No | No |
| Manage Team Members & Roles | Yes | Yes | No | No |
| Delete Targets & Organizations | Yes | No | No | No |

---

## 8. License & Security Disclaimer
Bridg Security is designed for defensive security testing, posture management, and compliance auditing. Ensure you have explicit authorization before scanning any API targets.
