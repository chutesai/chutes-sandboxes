"""docs/openapi.json, the public description of the sandbox API (tools/public_openapi.py)."""

from __future__ import annotations

import importlib.util
import json
import re

import jsonschema
import pytest

from tests.conftest import REPO_ROOT

SPEC = importlib.util.spec_from_file_location(
    "public_openapi", REPO_ROOT / "tools/public_openapi.py"
)
public_openapi = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(public_openapi)

DOCUMENT = json.loads((REPO_ROOT / "docs/openapi.json").read_text("utf-8"))
OPERATIONS = {
    (method.upper(), path): operation
    for path, item in DOCUMENT["paths"].items()
    for method, operation in item.items()
}


def problems(value, schema) -> list[str]:
    validator = jsonschema.Draft202012Validator({**schema, "components": DOCUMENT["components"]})
    return [error.message for error in validator.iter_errors(value)]


def test_the_committed_file_is_what_the_contract_and_the_words_give():
    assert public_openapi.main(["--check"]) == 0


def test_a_new_operation_or_code_of_the_contract_stops_the_build():
    contract = json.loads(public_openapi.CONTRACT.read_text("utf-8"))
    codes = json.loads(public_openapi.CODES.read_text("utf-8"))
    words = public_openapi.tomllib.loads(public_openapi.WORDS.read_text("utf-8"))
    contract["paths"]["/v1/new"] = {"get": {"responses": {"200": {"description": "new"}}}}
    with pytest.raises(public_openapi.Mismatch, match="GET /v1/new"):
        public_openapi.Builder(contract, codes, words).document()
    del contract["paths"]["/v1/new"]
    codes["codes"].append({**codes["codes"][0], "error_code": "new_code"})
    with pytest.raises(public_openapi.Mismatch, match="new_code"):
        public_openapi.Builder(contract, codes, words).document()


def test_every_schema_is_valid_and_every_example_fits_its_schema():
    for name, schema in DOCUMENT["components"]["schemas"].items():
        jsonschema.Draft202012Validator.check_schema(schema)
        assert public_openapi.refs(schema) <= set(DOCUMENT["components"]["schemas"]), name
    seen = 0
    for operation in OPERATIONS.values():
        parts = [operation.get("requestBody", {}), *operation["responses"].values()]
        for media in (m for part in parts for m in part.get("content", {}).values()):
            for example in media.get("examples", {}).values():
                assert problems(example["value"], media["schema"]) == []
                seen += 1
    assert seen >= 9


def test_create_run_and_delete_have_examples():
    for key in (
        ("POST", "/v1/sandboxes"),
        ("POST", "/v1/sandboxes/{id}/exec"),
        ("DELETE", "/v1/sandboxes/{id}"),
    ):
        assert '"examples"' in json.dumps(OPERATIONS[key]), key


def described(node) -> set[str]:
    """Every description, summary and title in ``node``."""
    if isinstance(node, list):
        return set().union(*(described(value) for value in node))
    if not isinstance(node, dict):
        return set()
    own = {
        node[key] for key in ("description", "summary", "title") if isinstance(node.get(key), str)
    }
    return own.union(*(described(value) for value in node.values()))


def test_every_sentence_is_the_descriptions_own():
    contract = described(json.loads(public_openapi.CONTRACT.read_text("utf-8")))
    assert len(contract) > 300
    assert contract & described(DOCUMENT) == set()


def test_it_names_no_route_header_or_field_that_a_caller_does_not_have():
    text = json.dumps(DOCUMENT)
    for word in ("/internal/", "chutes-credential", "X-Chutes-Sandbox-Account", "model_credential"):
        assert word not in text
    assert "run" not in DOCUMENT["components"]["schemas"]["CreateSandboxRequest"]["properties"]


def test_every_call_of_the_client_is_described():
    """The client's routes, but the hosted runner's own."""
    source = (REPO_ROOT / "src/chutes_sandboxes/client.py").read_text("utf-8")
    routes = [route for route in re.findall(r'"(/v1/[^"?]*)"', source) if not route.endswith("/")]
    called = {re.sub(r"\{[^}]*\}", "{}", route) for route in routes}
    described = {re.sub(r"\{[^}]*\}", "{}", path) for _, path in OPERATIONS}
    assert len(called) > 25
    assert called - described == set()


def test_only_the_share_links_need_no_credential():
    for (_, path), operation in OPERATIONS.items():
        assert ("security" in operation) == path.startswith("/public/"), path
    assert set(DOCUMENT["components"]["securitySchemes"]) == {"sandboxToken", "apiKey"}
