
import copy
import json
from typing import Any

import yaml


HTTP_METHODS = {
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
}


class OpenAPIParseError(ValueError):
    """Raised when an OpenAPI or Swagger document is invalid."""


def _load_document(document: str | bytes | dict) -> dict:
    """Load a JSON or YAML specification."""

    if isinstance(document, dict):
        return copy.deepcopy(document)

    if isinstance(document, bytes):
        try:
            document = document.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise OpenAPIParseError(
                "Specification must use UTF-8 encoding."
            ) from exc

    if not isinstance(document, str):
        raise OpenAPIParseError(
            "Specification must be a JSON string, YAML string or dictionary."
        )

    try:
        data = json.loads(document)
    except json.JSONDecodeError:
        try:
            data = yaml.safe_load(document)
        except yaml.YAMLError as exc:
            raise OpenAPIParseError(
                "Unable to parse JSON or YAML specification."
            ) from exc

    if not isinstance(data, dict):
        raise OpenAPIParseError(
            "Specification root must be a JSON or YAML object."
        )

    return data


def _json_pointer(root: dict, reference: str) -> Any:
    """Resolve a local JSON pointer."""

    if reference == "#":
        return root

    if not reference.startswith("#/"):
        raise OpenAPIParseError(
            "Only local specification references are supported."
        )

    current = root

    for part in reference[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")

        if not isinstance(current, dict) or part not in current:
            raise OpenAPIParseError(
                f"Unresolved local reference: {reference}"
            )

        current = current[part]

    return current


def _resolve_refs(
    value: Any,
    root: dict,
    stack: tuple[str, ...] = ()
) -> Any:
    """
    Resolve local $ref references.

    External references are deliberately not fetched.
    """

    if isinstance(value, list):
        return [
            _resolve_refs(item, root, stack)
            for item in value
        ]

    if not isinstance(value, dict):
        return copy.deepcopy(value)

    if "$ref" in value:
        reference = value["$ref"]

        if not isinstance(reference, str):
            raise OpenAPIParseError("Invalid $ref value.")

        if not reference.startswith("#"):
            # Preserve external references without making network requests.
            return copy.deepcopy(value)

        if reference in stack:
            # Avoid infinite recursion in circular schema references.
            return {"$ref": reference}

        referenced_value = _json_pointer(root, reference)

        resolved = _resolve_refs(
            referenced_value,
            root,
            stack + (reference,)
        )

        siblings = {
            key: item
            for key, item in value.items()
            if key != "$ref"
        }

        if isinstance(resolved, dict):
            resolved.update(
                _resolve_refs(siblings, root, stack)
            )

        return resolved

    return {
        key: _resolve_refs(item, root, stack)
        for key, item in value.items()
    }


def _get_parameter_schema(parameter: dict) -> Any:
    """Extract a parameter schema from OpenAPI 3 or Swagger 2."""

    if "schema" in parameter:
        return parameter["schema"]

    content = parameter.get("content", {})

    if isinstance(content, dict):
        for media_type in (
            "application/json",
            "application/xml"
        ):
            media = content.get(media_type)

            if isinstance(media, dict) and "schema" in media:
                return media["schema"]

        for media in content.values():
            if isinstance(media, dict) and "schema" in media:
                return media["schema"]

    return None


def _extract_parameters(
    root: dict,
    path_parameters: list,
    operation_parameters: list
) -> list[dict]:
    """Combine path-level and operation-level parameters."""

    combined = {}

    for parameter in path_parameters + operation_parameters:
        parameter = _resolve_refs(parameter, root)

        if not isinstance(parameter, dict):
            continue

        name = parameter.get("name")
        location = parameter.get("in")

        if not name or not location:
            continue

        # Operation-level definitions override path-level definitions.
        key = (name, location)

        combined[key] = {
            "name": name,
            "in": location,
            "required": bool(parameter.get("required", False)),
            "description": parameter.get("description"),
            "schema": _get_parameter_schema(parameter),
        }

    return list(combined.values())


def _extract_request_schema(
    root: dict,
    operation: dict,
    swagger_2: bool
) -> dict | None:
    """Extract the request body schema."""

    if swagger_2:
        parameters = operation.get("parameters", [])

        for parameter in parameters:
            parameter = _resolve_refs(parameter, root)

            if parameter.get("in") == "body":
                return {
                    "content_type": "application/json",
                    "required": bool(parameter.get("required", False)),
                    "schema": parameter.get("schema"),
                }

        form_parameters = [
            parameter
            for parameter in parameters
            if parameter.get("in") == "formData"
        ]

        if form_parameters:
            properties = {}

            for parameter in form_parameters:
                name = parameter.get("name")

                if name:
                    properties[name] = {
                        "type": parameter.get("type", "string")
                    }

            return {
                "content_type": "multipart/form-data",
                "required": False,
                "schema": {
                    "type": "object",
                    "properties": properties,
                },
            }

        return None

    request_body = operation.get("requestBody")

    if not request_body:
        return None

    request_body = _resolve_refs(request_body, root)

    content = request_body.get("content", {})

    if not isinstance(content, dict) or not content:
        return None

    media_priority = [
        "application/json",
        "application/*+json",
        "multipart/form-data",
        "application/x-www-form-urlencoded",
    ]

    selected_type = None
    selected_content = None

    for media_type in media_priority:
        if media_type in content:
            selected_type = media_type
            selected_content = content[media_type]
            break

    if selected_content is None:
        selected_type = next(iter(content))
        selected_content = content[selected_type]

    return {
        "content_type": selected_type,
        "required": bool(request_body.get("required", False)),
        "schema": selected_content.get("schema"),
    }


def _extract_response_schema(
    root: dict,
    operation: dict,
    swagger_2: bool
) -> dict | None:
    """Extract the first documented successful response schema."""

    responses = operation.get("responses", {})

    if not isinstance(responses, dict):
        return None

    successful_codes = sorted(
        [
            code
            for code in responses
            if str(code).startswith("2") and str(code).isdigit()
        ],
        key=lambda code: int(code)
    )

    for status_code in successful_codes:
        response = _resolve_refs(
            responses[status_code],
            root
        )

        if swagger_2:
            schema = response.get("schema")

            if schema is not None:
                return {
                    "status_code": str(status_code),
                    "description": response.get("description"),
                    "schema": schema,
                }

            continue

        content = response.get("content", {})

        if not isinstance(content, dict) or not content:
            continue

        selected_type = (
            "application/json"
            if "application/json" in content
            else next(iter(content))
        )

        media = content[selected_type]

        return {
            "status_code": str(status_code),
            "description": response.get("description"),
            "content_type": selected_type,
            "schema": media.get("schema"),
        }

    return None


def _authentication_required(
    root: dict,
    operation: dict
) -> bool | None:
    """
    Determine whether authentication is documented.

    None means the specification does not provide enough information.
    """

    security = operation.get(
        "security",
        root.get("security")
    )

    if security is None:
        return None

    return bool(security)


def parse_openapi_document(
    document: str | bytes | dict
) -> list[dict]:
    """
    Parse OpenAPI 3.x or Swagger 2.0 documents.

    Returns normalized endpoint dictionaries compatible
    with the api_endpoints database table.
    """

    root = _load_document(document)

    openapi_version = root.get("openapi")
    swagger_version = root.get("swagger")

    swagger_2 = swagger_version == "2.0"

    if not swagger_2:
        if not isinstance(openapi_version, str):
            raise OpenAPIParseError(
                "Unsupported specification. Expected OpenAPI 3.x or Swagger 2.0."
            )

        if not (
            openapi_version.startswith("3.0.")
            or openapi_version.startswith("3.1.")
        ):
            raise OpenAPIParseError(
                f"Unsupported OpenAPI version: {openapi_version}"
            )

    paths = root.get("paths")

    if not isinstance(paths, dict):
        raise OpenAPIParseError(
            "Specification does not contain a valid paths object."
        )

    endpoints = []

    for path, path_item in paths.items():

        if not isinstance(path, str) or not path.startswith("/"):
            continue

        path_item = _resolve_refs(path_item, root)

        if not isinstance(path_item, dict):
            continue

        path_parameters = path_item.get("parameters", [])

        if not isinstance(path_parameters, list):
            path_parameters = []

        for method, operation in path_item.items():

            method = method.lower()

            if method not in HTTP_METHODS:
                continue

            if not isinstance(operation, dict):
                continue

            operation = _resolve_refs(operation, root)

            operation_parameters = operation.get(
                "parameters", []
            )

            if not isinstance(operation_parameters, list):
                operation_parameters = []

            parameters = _extract_parameters(
                root,
                path_parameters,
                operation_parameters
            )

            request_schema = _extract_request_schema(
                root,
                operation,
                swagger_2
            )

            response_schema = _extract_response_schema(
                root,
                operation,
                swagger_2
            )

            tags = operation.get("tags", [])

            if not isinstance(tags, list):
                tags = []

            endpoint = {
                "path": path,
                "method": method.upper(),
                "operation_id": operation.get("operationId"),
                "summary": operation.get("summary"),
                "description": operation.get("description"),
                "tags": [
                    tag for tag in tags
                    if isinstance(tag, str)
                ],
                "parameters": parameters,
                "request_schema": request_schema,
                "response_schema": response_schema,
                "auth_required": _authentication_required(
                    root,
                    operation
                ),
                "discovery_sources": ["openapi"],
            }

            endpoints.append(endpoint)

    return endpoints
