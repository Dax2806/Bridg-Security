import pytest
from app.services.openapi_parser import parse_openapi_document, OpenAPIParseError


def test_parse_valid_openapi_3_json():
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Test Store API", "version": "1.0.0"},
        "paths": {
            "/api/items": {
                "get": {
                    "summary": "List items",
                    "tags": ["Items"],
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "array",
                                        "items": {"type": "object", "properties": {"id": {"type": "integer"}}},
                                    }
                                }
                            },
                        }
                    },
                },
                "post": {
                    "summary": "Create item",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"name": {"type": "string"}},
                                }
                            }
                        }
                    },
                    "responses": {"201": {"description": "Created"}},
                },
            },
            "/api/items/{id}": {
                "parameters": [{"name": "id", "in": "path", "required": True}],
                "get": {
                    "summary": "Get item",
                    "responses": {"200": {"description": "OK"}},
                },
            },
        },
    }

    endpoints = parse_openapi_document(spec)
    assert len(endpoints) == 3

    get_items = next(e for e in endpoints if e["path"] == "/api/items" and e["method"] == "GET")
    assert get_items["summary"] == "List items"
    assert get_items["tags"] == ["Items"]
    assert get_items["response_schema"] is not None

    post_item = next(e for e in endpoints if e["path"] == "/api/items" and e["method"] == "POST")
    assert post_item["request_schema"] is not None

    get_by_id = next(e for e in endpoints if e["path"] == "/api/items/{id}")
    assert len(get_by_id["parameters"]) == 1
    assert get_by_id["parameters"][0]["name"] == "id"


def test_parse_invalid_spec():
    with pytest.raises(OpenAPIParseError):
        parse_openapi_document("invalid json or yaml :: [[")

    with pytest.raises(OpenAPIParseError):
        parse_openapi_document({"some_key": "no_openapi_or_swagger"})
