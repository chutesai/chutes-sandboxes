"""The public description of the sandbox API, as a caller of vms.chutes.ai gets it.

    python tools/public_openapi.py           # writes docs/openapi.json
    python tools/public_openapi.py --check   # compares it
        --site <checkout>                    # and the site's rules, with its backend
        --chutes-api <checkout>              # and the API's limits, with the API

Two sources: the sandbox API's contract (``tests/fixtures/api``, byte copies that
``tools/sync_shared.py`` compares with the API's repository) and ``tools/public_openapi.toml``: the
words, the routes and fields that no caller of the site has, and the codes the site answers itself.

No description of the contract goes into the result. The run stops when the two sources do not fit:
an operation, an error code or a request's field of the contract that the TOML does not describe, or
a name in the TOML that the contract does not have.
"""

from __future__ import annotations

import argparse
import ast
import copy
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "tests/fixtures/api/openapi.json"
CODES = ROOT / "tests/fixtures/api/error-codes.json"
WORDS = ROOT / "tools/public_openapi.toml"
OUT = ROOT / "docs/openapi.json"

METHODS = ("get", "put", "post", "delete")
REF = "#/components/schemas/"
PUBLIC = "/v1/public/"
SHARED = re.compile(r"/v1/public/batches/\{id\}")
# Client generators take raw bytes in this form.
BYTES = {"schema": {"type": "string", "format": "binary"}}
SHA256 = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
STATUS_WORDS = {200: "OK", 201: "Created", 202: "Accepted"}


class Mismatch(Exception):
    """The contract and the TOML do not fit."""


class Builder:
    def __init__(self, contract: dict, codes: dict, words: dict):
        # The contract's name of the refusal, in every reference too.
        self.contract = json.loads(json.dumps(contract).replace("ErrorEnvelope", "Error"))
        self.table = codes
        self.words = words
        self.schemas: dict[str, Any] = self.contract["components"]["schemas"]
        self.used: set[tuple[str, str]] = set()

    def word(self, table: str, name: str) -> Any:
        """An entry of a TOML table, marked as used."""
        value = self.words.get(table, {}).get(name)
        if value is not None:
            self.used.add((table, name))
        return value

    # --------------------------------------------------------------------------- error codes

    def error_codes(self) -> dict[str, dict]:
        """Every code a caller can meet: its status, whether to send again, and its meaning."""
        meanings, hidden = self.words["codes"], set(self.words["hidden"]["codes"])
        found: dict[str, dict] = {}
        for row in self.table["codes"]:
            code = row["error_code"]
            if code in hidden:
                continue
            if code not in meanings:
                raise Mismatch(f"the contract's code {code} is not in [codes]")
            found[code] = {
                "code": code,
                "status": row["http_status"],
                "retryable": row["retryable"],
                "meaning": meanings[code],
            }
            if row["source"] == "view":  # never a status: SandboxView.error only
                del found[code]["status"]
                found[code]["in"] = "SandboxView.error"
        gone = set(meanings) - set(found) | hidden - {r["error_code"] for r in self.table["codes"]}
        if gone:
            raise Mismatch(f"codes the contract does not have: {sorted(gone)}")
        for code, (status, meaning) in self.words["site"]["codes"].items():
            found[code] = {
                "code": code,
                "status": status,
                "retryable": status in (429, 503),
                "meaning": meaning,
            }
        return dict(sorted(found.items(), key=lambda item: (item[1].get("status", 599), item[0])))

    # --------------------------------------------------------------------------- schemas

    def tidy(self, node: Any, name: str = "") -> Any:
        """A schema with the TOML's words in place of the contract's titles and descriptions, which
        are for the people who run the service, and with whole numbers as integers."""
        if isinstance(node, list):
            return [self.tidy(item) for item in node]
        if not isinstance(node, dict):
            return int(node) if isinstance(node, float) and node.is_integer() else node
        kept = {}
        for key, value in node.items():
            if key in ("title", "description") and isinstance(value, str):
                continue
            if key == "properties":
                kept[key] = {
                    field: self.tidy(schema, f"{name}.{field}") for field, schema in value.items()
                }
            else:
                kept[key] = value if key in ("enum", "mapping", "const") else self.tidy(value)
        if name and (text := self.word("text", name)):
            kept["description"] = text
        return kept

    def public_schemas(self) -> None:
        for field in self.words["hidden"]["fields"]:
            model, _, prop = field.partition(".")
            if self.schemas[model]["properties"].pop(prop, None) is None:
                raise Mismatch(f"{field} is not in the contract")
        for field, text in self.words["replace"].items():
            model, _, prop = field.partition(".")
            if prop not in self.schemas[model]["properties"]:
                raise Mismatch(f"{field} is not in the contract")
            self.schemas[model]["properties"][prop] = json.loads(text)
        self.schemas = {name: self.tidy(schema, name) for name, schema in self.schemas.items()}
        for name, text in self.words["schemas"].items():
            self.schemas[name] = json.loads(text)
        error = self.schemas["Error"]
        error["description"] = "A refusal."
        fields = error["properties"]
        fields["error_code"]["description"] = "One of `x-error-codes`."
        fields["message"]["description"] = "What went wrong, for a person."
        fields["retryable"]["description"] = "The same request can be sent again."
        fields["request_id"]["description"] = "Name it when you ask for help."
        fields["details"]["description"] = "The field and the reason, where the code has them."
        error["x-error-codes"] = list(self.codes.values())

    # --------------------------------------------------------------------------- operations

    def path(self, path: str) -> str:
        """The contract's path under the site's base URL: the share links' reads have a prefix of
        their own there."""
        if SHARED.fullmatch(path):
            return "/public/batches/{id}"
        if path.startswith(PUBLIC):
            return "/public/v1/" + path[len(PUBLIC) :]
        return path

    def parameters(self, key: str, operation: dict) -> list[dict]:
        kept = []
        for parameter in operation.get("parameters", []):
            name = parameter["name"]
            if f"{key} {name}" in self.words["hidden"]["parameters"]:
                self.used.add(("hidden", f"{key} {name}"))
                continue
            schema = self.tidy(parameter["schema"])
            if not parameter["required"] and "anyOf" in schema:
                # An absent parameter, not a null one.
                options = [part for part in schema["anyOf"] if part != {"type": "null"}]
                schema = options[0] if len(options) == 1 else {**schema, "anyOf": options}
            replaced = self.word("parameter_schema", f"{key} {name}") or self.word(
                "parameter_schema", name
            )
            public = {
                "name": name,
                "in": parameter["in"],
                "required": parameter["required"],
                "schema": json.loads(replaced) if replaced else schema,
            }
            text = self.word("parameters", f"{key} {name}") or self.word("parameters", name)
            if text:
                public["description"] = text
            kept.append(public)
        return kept

    def example(self, name: str, media: dict) -> None:
        text = self.word("examples", name)
        if text is None:
            return
        if text.startswith("@view:"):
            view = text.removeprefix("@view:")
            media["examples"] = {view: {"value": json.loads(self.words["views"][view])}}
            return
        media["examples"] = {title: {"value": value} for title, value in json.loads(text).items()}

    def answers(self, key: str, operation: dict, words: dict, shared: bool) -> dict:
        found: dict[str, dict] = {}
        for status, answer in operation["responses"].items():
            if not status.startswith("2"):
                continue
            public: dict[str, Any] = {
                "description": words.get("answers", {}).get(status, STATUS_WORDS[int(status)])
            }
            content = {
                media: self.tidy(value) for media, value in answer.get("content", {}).items()
            }
            if len(content) > 1:  # bytes: the generated JSON entry beside them is none
                content.pop("application/json")
            schema = self.word("answers", f"{key} {status}")
            if schema:
                content = {"application/json": {"schema": {"$ref": REF + schema}}}
            for media, value in content.items():
                if media != "application/json":
                    content[media] = copy.deepcopy(BYTES)
                elif value.get("schema") == {}:
                    value["schema"] = {"type": "object"}
                self.example(f"{key} {status}", content[media])
            if content:
                public["content"] = content
            if "application/json" not in content and not shared:
                # The site sends a share link's bytes without them.
                named = answer.get("headers") or {"X-Sandbox-Content-Sha256": {"schema": SHA256}}
                public["headers"] = {
                    name: {"description": self.word("headers", name), "schema": value["schema"]}
                    for name, value in named.items()
                }
            found[status] = public
        if "replay" in words:
            found["200"] = {**copy.deepcopy(found.get("201") or found["202"])}
            found["200"]["description"] = words["replay"]
            for media in found["200"].get("content", {}).values():
                media.pop("examples", None)
        by_status: dict[int, list[str]] = {}
        for code in self.codes_of(key, words):
            by_status.setdefault(self.codes[code]["status"], []).append(code)
        if shared:
            by_status = {404: ["not_found"], **by_status}
        for status in sorted(by_status):
            found[str(status)] = {
                "description": ", ".join(f"`{code}`" for code in by_status[status]),
                "content": {"application/json": {"schema": {"$ref": REF + "Error"}}},
            }
        found["default"] = {"$ref": "#/components/responses/Refused"}
        return dict(sorted(found.items()))

    def codes_of(self, key: str, words: dict) -> list[str]:
        named: list[str] = []
        for code in words.get("codes", []):
            named += self.words["groups"][code[1:]] if code.startswith("@") else [code]
        for code in named:
            if code not in self.codes:
                raise Mismatch(f"{key} names the code {code}, which no caller meets")
            if "status" not in self.codes[code]:
                raise Mismatch(f"{key} names {code}, which is never an HTTP answer")
        return list(dict.fromkeys(named))

    def operations(self) -> dict[str, dict]:
        hidden, known = set(self.words["hidden"]["operations"]), self.words["operations"]
        paths: dict[str, dict] = {}
        seen, ids = set(), set()
        for path, item in self.contract["paths"].items():
            for method in METHODS:
                if method not in item:
                    continue
                key = f"{method.upper()} {path}"
                seen.add(key)
                if key in hidden:
                    continue
                if key not in known:
                    raise Mismatch(f"the contract's operation {key} is not in [operations]")
                words, operation = known[key], item[method]
                if words["id"] in ids:
                    raise Mismatch(f"two operations are named {words['id']}")
                ids.add(words["id"])
                shared = path.startswith(PUBLIC)
                public: dict[str, Any] = {
                    "operationId": words["id"],
                    "tags": [words["tag"]],
                    "summary": words["summary"],
                }
                if "description" in words:
                    public["description"] = words["description"]
                parameters = self.parameters(key, operation)
                if parameters:
                    public["parameters"] = parameters
                body = operation.get("requestBody")
                if body:
                    public["requestBody"] = self.body(key, body)
                public["responses"] = self.answers(key, operation, words, shared)
                if shared:
                    public["security"] = []
                paths.setdefault(self.path(path), {})[method] = public
        gone = (set(known) | hidden) - seen
        if gone:
            raise Mismatch(f"operations the contract does not have: {sorted(gone)}")
        return dict(
            sorted(paths.items(), key=lambda item: (item[0].startswith("/public"), item[0]))
        )

    def body(self, key: str, body: dict) -> dict:
        content = {}
        for media, value in body["content"].items():
            if media == "application/json" and "$ref" not in json.dumps(value):
                content[media] = {"schema": {"type": "object"}}  # a sealed envelope, sent as made
            elif media == "application/json":
                content[media] = {"schema": self.tidy(value["schema"])}
            else:
                content[media] = copy.deepcopy(BYTES)
            self.example(key, content[media])
        return {"required": body.get("required", False), "content": content}

    def reached(self, names: set[str]) -> dict[str, dict]:
        """The schemas ``names`` and every one they lead to."""
        todo, seen = set(names), set()
        while todo:
            name = todo.pop()
            seen.add(name)
            todo |= refs(self.schemas[name]) - seen
        return {name: schema for name, schema in self.schemas.items() if name in seen}

    def sent(self, document: dict) -> None:
        """Every field a caller can send has its words, so a new one is noticed."""
        bodies = [
            operation.get("requestBody")
            for item in document["paths"].values()
            for operation in item.values()
        ]
        bare = [
            f"{name}.{field}"
            for name, schema in self.reached(refs(bodies)).items()
            for field, value in schema.get("properties", {}).items()
            if "description" not in value and "const" not in value
        ]
        if bare:
            raise Mismatch(f"fields of a request without words in [text]: {bare}")

    # --------------------------------------------------------------------------- the document

    def document(self) -> dict:
        self.codes = self.error_codes()
        self.public_schemas()
        paths = self.operations()
        for table in ("text", "parameters", "parameter_schema", "headers", "examples", "answers"):
            left = [name for name in self.words[table] if (table, name) not in self.used]
            if left:
                raise Mismatch(f"[{table}] names what the contract does not have: {left}")
        parameters = self.words["hidden"]["parameters"]
        left = [name for name in parameters if ("hidden", name) not in self.used]
        if left:
            raise Mismatch(f"hidden parameters the contract does not have: {left}")
        words = self.words
        document = {
            "openapi": "3.1.0",
            "info": {
                "title": words["info"]["title"],
                "version": self.contract["info"]["version"],
                "description": words["info"]["description"].strip(),
            },
            "servers": [
                {"url": url, "description": text} for url, text in words["servers"].items()
            ],
            "externalDocs": words["docs"],
            "security": [{name: []} for name in words["security"]],
            "tags": [{"name": name, "description": text} for name, text in words["tags"].items()],
            "paths": paths,
            "components": {
                "securitySchemes": {
                    name: {"type": "http", "scheme": "bearer", **scheme}
                    for name, scheme in words["security"].items()
                },
                "responses": {
                    "Refused": {
                        "description": "Any other refusal",
                        "headers": {
                            "Retry-After": {
                                "description": "Seconds to wait before the request is sent again",
                                "schema": {"type": "integer"},
                            }
                        },
                        "content": {"application/json": {"schema": {"$ref": REF + "Error"}}},
                    }
                },
                "schemas": self.schemas,
            },
        }
        self.sent(document)
        schemas = refs(document["paths"]) | refs(document["components"]["responses"])
        document["components"]["schemas"] = self.reached(schemas)
        schemas = document["components"]["schemas"]
        document["components"]["schemas"] = dict(sorted(schemas.items()))
        return document


def refs(node: Any) -> set[str]:
    """The schemas ``node`` names."""
    if isinstance(node, dict):
        own = {
            value.removeprefix(REF)
            for value in node.values()
            if isinstance(value, str) and value.startswith(REF)
        }
        return own.union(*(refs(value) for value in node.values()))
    if isinstance(node, list):
        return set().union(*(refs(value) for value in node))
    return set()


def build() -> dict:
    return Builder(
        json.loads(CONTRACT.read_text("utf-8")),
        json.loads(CODES.read_text("utf-8")),
        tomllib.loads(WORDS.read_text("utf-8")),
    ).document()


def render(document: dict) -> bytes:
    return (json.dumps(document, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


# ------------------------------------------------------------------------------- the site's backend


# The functions that refuse a sandbox request there, by module.
KEY_CHECKS = {
    "api_keys": ("_check_row", "_account_rate", "_account_principal", "require_scope"),
    "compute_sandbox_billing": ("account_refusal", "prepare", "before_resume"),
}


def constants(path: Path) -> dict[str, Any]:
    """The module's top-level constants that are plain values, or products of them."""

    def value(node: ast.expr) -> Any:
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            return value(node.left) * value(node.right)
        if isinstance(node, ast.Name):
            return found[node.id]
        if isinstance(node, ast.Dict):
            return {ast.unparse(k): value(v) for k, v in zip(node.keys, node.values, strict=True)}
        return ast.literal_eval(node)

    found: dict[str, Any] = {}
    for statement in ast.parse(path.read_text("utf-8")).body:
        targets, expression = [], None
        if isinstance(statement, ast.Assign):
            targets, expression = statement.targets, statement.value
        for target in targets:
            names = target.elts if isinstance(target, ast.Tuple) else [target]
            values = (
                expression.elts
                if isinstance(expression, ast.Tuple) and isinstance(target, ast.Tuple)
                else [expression]
            )
            for name, node in zip(names, values, strict=False):
                try:
                    found[name.id] = value(node)
                except (AttributeError, KeyError, ValueError, TypeError):
                    continue
    return found


def differences(folder: Path, expected: dict[str, Any]) -> list[str]:
    """The constants of the modules in ``folder`` that are not what the TOML says."""
    problems, modules = [], {}
    for name, told in expected.items():
        module, _, constant = name.partition(".")
        if module not in modules:
            modules[module] = constants(folder / f"{module}.py")
        actual = json.loads(json.dumps(modules[module].get(constant)))
        if isinstance(told, dict) and isinstance(actual, dict):
            actual = {key: actual.get(key) for key in told}
        if actual != told:
            problems.append(f"{name} is {actual!r}, the description says {told!r}")
    return problems


def undescribed(app: Path, words: dict) -> list[str]:
    """The codes the site's backend answers itself that the TOML does not have."""
    described = set(words["site"]["codes"]) | set(words["codes"])
    answered = set(constants(app / "compute_sandbox.py")["ENVELOPE_CODES"].values())
    for module, functions in KEY_CHECKS.items():
        for function in ast.parse((app / f"{module}.py").read_text("utf-8")).body:
            if getattr(function, "name", None) in functions:
                answered |= {
                    call.args[1].value
                    for call in ast.walk(function)
                    if isinstance(call, ast.Call)
                    and getattr(call.func, "id", "") in ("_refused", "Refused")
                    and isinstance(call.args[1], ast.Constant)
                }
    return [f"the site answers {code}, which is not described" for code in answered - described]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare docs/openapi.json")
    parser.add_argument("--site", type=Path, help="with --check: the site's backend")
    parser.add_argument("--chutes-api", type=Path, help="with --check: the API's repository")
    args = parser.parse_args(argv)
    words = tomllib.loads(WORDS.read_text("utf-8"))
    try:
        content = render(build())
    except Mismatch as problem:
        print(f"public_openapi: {problem}", file=sys.stderr)
        return 1
    if not args.check:
        OUT.write_bytes(content)
        return 0
    problems = []
    if not OUT.exists() or OUT.read_bytes() != content:
        problems.append("docs/openapi.json is not what the sources give")
    if args.site:
        problems += differences(args.site / "app", words["site"]["constants"])
        problems += undescribed(args.site / "app", words)
    if args.chutes_api:
        problems += differences(args.chutes_api / "api/sandbox", words["api"]["constants"])
    for problem in problems:
        print(f"public_openapi: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
