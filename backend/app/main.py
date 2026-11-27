
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes.assessments import router as assessments_router
from app.api.routes.audit_logs import router as audit_logs_router
from app.api.routes.auth import router as auth_router
from app.api.routes.dashboard import router as dashboard_router
from app.api.routes.discovery import router as discovery_router
from app.api.routes.findings import router as findings_router
from app.api.routes.inventory import router as inventory_router
from app.api.routes.organization import router as organizations_router
from app.api.routes.reports import router as reports_router
from app.api.routes.targets import router as targets_router
from app.core.config import get_settings


# --------------------------------------------------
# Application Settings
# --------------------------------------------------

settings = get_settings()


# --------------------------------------------------
# FastAPI Application
# --------------------------------------------------

app = FastAPI(
    title=settings.app_name,
    description=(
        "Bridg Security - Enterprise API Security "
        "& Posture Management Platform"
    ),
    version="1.0.0",
)


# --------------------------------------------------
# CORS Configuration
# --------------------------------------------------

# Read allowed frontend origins from environment.
# Multiple origins can be separated by commas.

default_origins = (
    "http://localhost:5173,"
    "http://127.0.0.1:5173,"
    "http://localhost:5174,"
    "http://127.0.0.1:5174"
)

cors_origins = [
    origin.strip().rstrip("/")
    for origin in os.getenv(
        "CORS_ORIGINS",
        default_origins
    ).split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --------------------------------------------------
# API Routes
# --------------------------------------------------

app.include_router(
    auth_router,
    prefix="/api/v1"
)

app.include_router(
    organizations_router,
    prefix="/api/v1"
)

app.include_router(
    targets_router,
    prefix="/api/v1"
)

app.include_router(
    discovery_router,
    prefix="/api/v1"
)

app.include_router(
    inventory_router,
    prefix="/api/v1"
)

app.include_router(
    assessments_router,
    prefix="/api/v1"
)

app.include_router(
    findings_router,
    prefix="/api/v1"
)

app.include_router(
    dashboard_router,
    prefix="/api/v1"
)

app.include_router(
    audit_logs_router,
    prefix="/api/v1"
)

app.include_router(
    reports_router,
    prefix="/api/v1"
)


# --------------------------------------------------
# Root Endpoint
# --------------------------------------------------

@app.get("/")
async def root():
    return {
        "message": "Bridg Security Platform API is online",
        "status": "online",
        "version": "1.0.0",
    }


# --------------------------------------------------
# Health Check
# --------------------------------------------------

@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "Bridg Security Backend",
        "version": "1.0.0",
    }
