import uuid
from types import SimpleNamespace

import httpx
from fastapi.routing import APIRoute

from app.api.routes.inventory import get_target_endpoints, list_endpoints, router as inventory_router
from app.api.routes.targets import get_target, list_targets
from app.main import app


class _DummyResponse:
    def __init__(self, status_code: int, data):
        self.status_code = status_code
        self._data = data
        self.text = str(data)

    def json(self):
        return self._data


class _DummyAsyncClient:
    def __init__(self, handler, *args, **kwargs):
        self._handler = handler

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def get(self, url, headers=None, params=None):
        return self._handler(url, params or {})


def _run_sync_coro(coro):
    """Drive an async coroutine that awaits non-blocking mocks without creating a socketpair event loop."""
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise AssertionError("Coroutine unexpectedly yielded an incomplete future")


def _fake_auth():
    return {
        "user": {"id": str(uuid.uuid4())},
        "access_token": "test-token",
    }


def _patch_route_httpx(monkeypatch, module_path: str, handler):
    fake_httpx = SimpleNamespace(
        AsyncClient=lambda *args, **kwargs: _DummyAsyncClient(handler, *args, **kwargs),
        RequestError=httpx.RequestError,
    )
    monkeypatch.setattr(module_path, fake_httpx)


def _find_inventory_route(path: str, method: str = "GET") -> APIRoute:
    for route in inventory_router.routes:
        if isinstance(route, APIRoute) and route.path == path and method in route.methods:
            return route
    raise AssertionError(f"Route {method} {path} not found")


def test_inventory_routes_accept_limit_500_in_fastapi_schema():
    schema_paths = app.openapi()["paths"]
    assert "/api/v1/endpoints/" in schema_paths
    assert "/api/v1/targets/{target_id}/endpoints" in schema_paths

    for route_path in ("/endpoints/", "/targets/{target_id}/endpoints"):
        route = _find_inventory_route(route_path, "GET")
        limit_param = next(p for p in route.dependant.query_params if p.name == "limit")
        validated_value, errors = limit_param.validate(500, {}, loc=("query", "limit"))
        assert errors == []
        assert validated_value == 500

        _, over_limit_errors = limit_param.validate(501, {}, loc=("query", "limit"))
        assert len(over_limit_errors) > 0


def test_list_endpoints_supports_limit_500(monkeypatch):
    org_id = uuid.uuid4()
    captured = {}

    def handler(url, params):
        captured["url"] = url
        captured["params"] = params
        return _DummyResponse(
            200,
            [
                {
                    "id": str(uuid.uuid4()),
                    "organization_id": str(org_id),
                    "target_id": str(uuid.uuid4()),
                    "path": "/api/users",
                    "method": "GET",
                    "auth_required": False,
                    "parameters": [],
                    "discovery_sources": ["openapi"],
                }
            ],
        )

    _patch_route_httpx(monkeypatch, "app.api.routes.inventory.httpx", handler)

    body = _run_sync_coro(
        list_endpoints(
            organization_id=org_id,
            target_id=None,
            method=None,
            path=None,
            auth_required=None,
            search=None,
            discovery_source=None,
            limit=500,
            offset=0,
            context=_fake_auth(),
        )
    )
    assert body["success"] is True
    assert body["limit"] == 500
    assert body["count"] == 1
    assert captured["params"]["limit"] == 500


def test_get_target_endpoints_supports_limit_500(monkeypatch):
    target_id = uuid.uuid4()

    def handler(url, params):
        return _DummyResponse(200, [])

    _patch_route_httpx(monkeypatch, "app.api.routes.inventory.httpx", handler)

    body = _run_sync_coro(
        get_target_endpoints(
            target_id=target_id,
            method=None,
            limit=500,
            offset=0,
            context=_fake_auth(),
        )
    )
    assert body["success"] is True
    assert body["limit"] == 500


def test_list_targets_scopes_metrics_by_organization(monkeypatch):
    org_id = uuid.uuid4()
    target_id = str(uuid.uuid4())
    recorded_calls = []

    def handler(url, params):
        recorded_calls.append((url, params))
        if url.endswith("/api_targets"):
            return _DummyResponse(
                200,
                [
                    {
                        "id": target_id,
                        "organization_id": str(org_id),
                        "name": "Local Test API",
                        "base_url": "http://127.0.0.1:9000",
                        "environment": "development",
                        "status": "active",
                        "authorization_confirmed": True,
                        "created_at": "2026-11-28T00:00:00Z",
                    }
                ],
            )
        if url.endswith("/api_endpoints"):
            return _DummyResponse(
                200,
                [{"id": str(uuid.uuid4()), "target_id": target_id} for _ in range(3)],
            )
        if url.endswith("/api_security_assessments"):
            return _DummyResponse(
                200,
                [
                    {
                        "id": str(uuid.uuid4()),
                        "target_id": target_id,
                        "risk_score": 42.5,
                        "risk_level": "medium",
                        "status": "completed",
                    }
                ],
            )
        return _DummyResponse(200, [])

    _patch_route_httpx(monkeypatch, "app.api.routes.targets.httpx", handler)

    body = _run_sync_coro(list_targets(organization_id=org_id, context=_fake_auth()))
    target = body["targets"][0]
    assert target["endpoint_count"] == 3
    assert target["risk_score"] == 42.5
    assert target["risk_level"] == "medium"

    ep_call = next(p for u, p in recorded_calls if u.endswith("/api_endpoints"))
    ass_call = next(p for u, p in recorded_calls if u.endswith("/api_security_assessments"))
    assert ep_call["organization_id"] == f"eq.{org_id}"
    assert ass_call["organization_id"] == f"eq.{org_id}"


def test_get_target_uses_latest_completed_assessment_for_risk(monkeypatch):
    org_id = uuid.uuid4()
    target_id = uuid.uuid4()

    def handler(url, params):
        if url.endswith("/api_targets"):
            return _DummyResponse(
                200,
                [
                    {
                        "id": str(target_id),
                        "organization_id": str(org_id),
                        "name": "Payments API",
                        "base_url": "https://api.example.com",
                        "environment": "production",
                        "status": "active",
                        "authorization_confirmed": True,
                    }
                ],
            )
        if url.endswith("/api_endpoints"):
            return _DummyResponse(200, [{"id": str(uuid.uuid4()), "method": "GET"}])
        if url.endswith("/api_security_assessments"):
            return _DummyResponse(
                200,
                [
                    {
                        "id": str(uuid.uuid4()),
                        "target_id": str(target_id),
                        "status": "failed",
                        "risk_score": None,
                        "risk_level": None,
                    },
                    {
                        "id": str(uuid.uuid4()),
                        "target_id": str(target_id),
                        "status": "completed",
                        "risk_score": 68,
                        "risk_level": "high",
                    },
                ],
            )
        if url.endswith("/api_security_findings"):
            return _DummyResponse(200, [])
        return _DummyResponse(200, [])

    _patch_route_httpx(monkeypatch, "app.api.routes.targets.httpx", handler)

    body = _run_sync_coro(get_target(target_id=target_id, context=_fake_auth()))
    target = body["target"]
    assert target["risk_score"] == 68
    assert target["risk_level"] == "high"
    assert target["endpoint_count"] == 1
